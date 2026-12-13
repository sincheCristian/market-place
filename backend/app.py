import os
import random
import datetime
import base64
import binascii
from functools import wraps
import psycopg2
from psycopg2.extras import RealDictCursor
import jwt
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.exceptions import RequestEntityTooLarge
from flask import Flask, request, jsonify, render_template
from flask_cors import CORS
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
MAX_REQUEST_SIZE = 4_500_000
MAX_IMAGE_SIZE = MAX_REQUEST_SIZE
app.config["MAX_CONTENT_LENGTH"] = MAX_REQUEST_SIZE
CORS(app)
SECRET_KEY = os.getenv("SECRET_KEY")
DATABASE_URL = os.getenv("DATABASE_URL")

if not SECRET_KEY:
    raise RuntimeError("SECRET_KEY doit etre defini dans les variables d'environnement.")
if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL doit etre defini dans les variables d'environnement.")

@app.errorhandler(RequestEntityTooLarge)
def handle_request_entity_too_large(_error):
    return jsonify({"error": "La requête dépasse la limite de 4,5 Mo."}), 413

def get_db_connection():
    return psycopg2.connect(DATABASE_URL, cursor_factory=RealDictCursor)

def get_json_object():
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}

def get_image_mime_type(image_data):
    if image_data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if image_data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if image_data.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if image_data.startswith(b"RIFF") and image_data[8:12] == b"WEBP":
        return "image/webp"
    return None

# --- DÉCORATEURS DE SÉCURITÉ ---
def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        auth_header = request.headers.get("Authorization")
        if not auth_header or not auth_header.startswith("Bearer "):
            return jsonify({"error": "Token manquant ou invalide."}), 401
        token = auth_header.split(" ")[1]
        try:
            data = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
            request.user_id = data["user_id"]
            request.user_role = data["role"]
        except Exception:
            return jsonify({"error": "Session expirée ou invalide."}), 401
        return f(*args, **kwargs)
    return decorated

def admin_required(f):
    @wraps(f)
    @token_required
    def decorated(*args, **kwargs):
        if request.user_role != "admin":
            return jsonify({"error": "Accès réservé au vendeur (Admin)."}), 403
        return f(*args, **kwargs)
    return decorated

def client_required(f):
    @wraps(f)
    @token_required
    def decorated(*args, **kwargs):
        if request.user_role != "client":
            return jsonify({"error": "Accès réservé aux clients."}), 403
        return f(*args, **kwargs)
    return decorated

# --- ROUTES DES PAGES HTML (SÉPARATION CLIENT / VENDEUR) ---
@app.route("/")
def page_boutique():
    return render_template("boutique.html", page="catalogue")

@app.route("/panier")
def page_panier():
    return render_template("boutique.html", page="cart")

@app.route("/mes-commandes")
def page_mes_commandes():
    return render_template("boutique.html", page="orders")

@app.route("/connexion")
def page_client_login():
    return render_template("login.html")

@app.route("/commande/<string:order_code>")
def page_commande(order_code):
    return render_template("commande.html", order_code=order_code)

@app.route("/vendeur-login")
def page_admin_login():
    return render_template("login.html")

@app.route("/admin")
def page_admin():
    return render_template("admin.html")

# --- AUTHENTIFICATION ---
@app.route("/api/register", methods=["POST"])
def register():
    data = get_json_object()
    full_name = (data.get("full_name") or "").strip()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    phone = (data.get("phone") or "").strip()
    address = data.get("address", "")

    if not all([full_name, email, password, phone]):
        return jsonify({"error": "Tous les champs obligatoires doivent être remplis."}), 400
    if len(full_name) > 120 or len(email) > 254 or len(phone) > 30:
        return jsonify({"error": "Une ou plusieurs informations sont trop longues."}), 400
    if len(password) < 8:
        return jsonify({"error": "Le mot de passe doit contenir au moins 8 caracteres."}), 400
    if "@" not in email or "." not in email:
        return jsonify({"error": "Adresse email invalide."}), 400

    hashed_pw = generate_password_hash(password)

    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute(
            """
            INSERT INTO users (full_name, email, password_hash, phone, address, role)
            VALUES (%s, %s, %s, %s, %s, 'client')
            RETURNING id, full_name, email, role;
            """,
            (full_name, email, hashed_pw, phone, address)
        )
        new_user = cur.fetchone()
        conn.commit()
        cur.close()
        conn.close()
        return jsonify({"message": "Compte créé avec succès !", "user": new_user}), 201
    except psycopg2.errors.UniqueViolation:
        if "conn" in locals():
            conn.rollback()
            conn.close()
        return jsonify({"error": "Cet email est déjà utilisé."}), 409
    except Exception as e:
        if "conn" in locals():
            conn.rollback()
            conn.close()
        app.logger.exception("Erreur lors de l'inscription")
        return jsonify({"error": "Impossible de creer le compte pour le moment."}), 500

@app.route("/api/login", methods=["POST"])
def login():
    data = get_json_object()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    portal = data.get("portal")
    if not email or not password:
        return jsonify({"error": "Email et mot de passe requis."}), 400
    if portal not in ("client", "admin", "auto"):
        return jsonify({"error": "Portail de connexion invalide."}), 400

    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT * FROM users WHERE email = %s;", (email,))
        user = cur.fetchone()
        cur.close()
        conn.close()
    except Exception:
        app.logger.exception("Erreur lors de la connexion")
        return jsonify({"error": "Service temporairement indisponible."}), 503

    if not user or not check_password_hash(user["password_hash"], password):
        return jsonify({"error": "Email ou mot de passe incorrect."}), 401

    if portal == "admin" and user["role"] != "admin":
        return jsonify({"error": "Accès refusé."}), 403
    if portal == "client" and user["role"] != "client":
        message = "Veuillez utiliser votre accès vendeur privé." if user["role"] == "admin" else "Accès refusé."
        return jsonify({"error": message}), 403
    if portal == "auto" and user["role"] not in ("admin", "client"):
        return jsonify({"error": "Accès refusé."}), 403

    token = jwt.encode(
        {
            "user_id": user["id"],
            "role": user["role"],
            "exp": datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=7)
        },
        SECRET_KEY,
        algorithm="HS256"
    )

    return jsonify({
        "token": token,
        "user": {
            "id": user["id"],
            "full_name": user["full_name"],
            "email": user["email"],
            "phone": user["phone"],
            "address": user["address"],
            "role": user["role"]
        }
    }), 200

# --- ROUTES PRODUITS & GESTION DES STOCKS ---
@app.route("/api/products", methods=["GET"])
def get_products():
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("SELECT * FROM products WHERE is_active = TRUE ORDER BY created_at DESC;")
    products = cur.fetchall()
    cur.close()
    conn.close()
    return jsonify(products), 200

@app.route("/api/products", methods=["POST"])
@admin_required
def add_product():
    data = request.form if request.mimetype == "multipart/form-data" else get_json_object()
    image_file = request.files.get("image")
    required = ("name", "category", "price", "stock_quantity")
    if any(field not in data for field in required):
        return jsonify({"error": "Nom, catégorie, prix et stock sont obligatoires."}), 400
    product_name = data.get("name")
    if not isinstance(product_name, str) or not product_name.strip():
        return jsonify({"error": "Le nom du produit est invalide."}), 400
    category = data["category"]
    if category not in ("Céréale", "Huile", "Légume", "Autres"):
        return jsonify({"error": "Catégorie invalide."}), 400
    try:
        price = float(data["price"])
        stock_quantity = int(data["stock_quantity"])
        low_stock_threshold = int(data.get("low_stock_threshold", 5))
    except (TypeError, ValueError):
        return jsonify({"error": "Prix ou stock invalide."}), 400
    if price < 0 or stock_quantity < 0 or low_stock_threshold < 0:
        return jsonify({"error": "Informations produit invalides."}), 400
    image_url = data.get("image_url", "") or ""
    if not isinstance(image_url, str):
        return jsonify({"error": "Le format de l’image est invalide."}), 400
    if image_file and image_file.filename:
        image_data = image_file.read()
        if len(image_data) > MAX_IMAGE_SIZE:
            return jsonify({"error": "L’image dépasse la limite de 4,5 Mo."}), 413
        image_mime_type = get_image_mime_type(image_data)
        if not image_mime_type:
            return jsonify({"error": "Choisissez une image JPG, PNG, WEBP ou GIF valide."}), 400
        image_url = f"data:{image_mime_type};base64,{base64.b64encode(image_data).decode('ascii')}"
    elif image_url.startswith("data:"):
        try:
            data_url_header, encoded_image = image_url.split(",", 1)
            image_mime_type, encoding = data_url_header[5:].split(";", 1)
            image_data = base64.b64decode(encoded_image, validate=True)
        except (ValueError, binascii.Error):
            return jsonify({"error": "L’image encodée n’est pas une Data URL valide."}), 400
        if encoding != "base64" or get_image_mime_type(image_data) != image_mime_type:
            return jsonify({"error": "La Data URL ne contient pas une image valide."}), 400

    conn = None
    cur = None
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        if image_url.startswith("data:image/"):
            cur.execute(
                """
                SELECT data_type
                FROM information_schema.columns
                WHERE table_schema = current_schema()
                  AND table_name = 'products'
                  AND column_name = 'image_url';
                """
            )
            image_column = cur.fetchone()
            if not image_column or image_column["data_type"] != "text":
                raise ValueError("La colonne products.image_url doit être de type TEXT dans Neon.")
        cur.execute(
            """
            INSERT INTO products (name, description, category, unit, price, stock_quantity, low_stock_threshold, image_url)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            RETURNING *;
            """,
            (
                product_name.strip(),
                data.get("description", ""),
                category,
                data.get("unit", "unité"),
                price,
                stock_quantity,
                low_stock_threshold,
                image_url
            )
        )
        new_product = cur.fetchone()
        conn.commit()
        return jsonify(new_product), 201
    except Exception as error:
        if conn:
            try:
                conn.rollback()
            except Exception:
                app.logger.exception("Impossible d’annuler la transaction après une erreur.")
        app.logger.exception("Erreur lors de l’ajout du produit")
        return jsonify({"error": str(error)}), 500
    finally:
        if cur:
            try:
                cur.close()
            except Exception:
                app.logger.exception("Impossible de fermer le curseur après l’ajout du produit.")
        if conn:
            try:
                conn.close()
            except Exception:
                app.logger.exception("Impossible de fermer la connexion après l’ajout du produit.")

@app.route("/api/products/<int:product_id>", methods=["PUT"])
@admin_required
def update_product(product_id):
    data = get_json_object()
    required = ("name", "category", "unit", "price", "stock_quantity")
    if any(field not in data for field in required):
        return jsonify({"error": "Toutes les informations du produit sont requises."}), 400
    try:
        price = float(data["price"])
        stock_quantity = int(data["stock_quantity"])
    except (TypeError, ValueError):
        return jsonify({"error": "Prix ou stock invalide."}), 400
    if price < 0 or stock_quantity < 0:
        return jsonify({"error": "Prix et stock doivent etre positifs."}), 400
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute(
        """
        UPDATE products
        SET name = %s, category = %s, unit = %s, price = %s, stock_quantity = %s, image_url = %s
        WHERE id = %s
        RETURNING *;
        """,
        (data["name"].strip(), data["category"], data["unit"], price, stock_quantity, data.get("image_url", ""), product_id)
    )
    updated = cur.fetchone()
    conn.commit()
    cur.close()
    conn.close()
    return jsonify(updated), 200

@app.route("/api/products/<int:product_id>", methods=["DELETE"])
@admin_required
def delete_product(product_id):
    conn = None
    cur = None
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT id FROM products WHERE id = %s FOR UPDATE;", (product_id,))
        product = cur.fetchone()
        if not product:
            conn.rollback()
            return jsonify({"error": "Produit introuvable."}), 404

        cur.execute("SELECT 1 FROM order_items WHERE product_id = %s LIMIT 1;", (product_id,))
        has_order_history = cur.fetchone() is not None
        if has_order_history:
            cur.execute("UPDATE products SET is_active = FALSE WHERE id = %s;", (product_id,))
            message = "Produit retiré de la boutique. Il reste dans l’historique des commandes."
        else:
            cur.execute("DELETE FROM products WHERE id = %s;", (product_id,))
            message = "Produit supprimé avec succès."

        conn.commit()
        return jsonify({"message": message}), 200
    except Exception as error:
        if conn:
            try:
                conn.rollback()
            except Exception:
                app.logger.exception("Impossible d’annuler la suppression du produit.")
        app.logger.exception("Erreur lors de la suppression du produit")
        return jsonify({"error": str(error)}), 500
    finally:
        if cur:
            try:
                cur.close()
            except Exception:
                app.logger.exception("Impossible de fermer le curseur après la suppression du produit.")
        if conn:
            try:
                conn.close()
            except Exception:
                app.logger.exception("Impossible de fermer la connexion après la suppression du produit.")

# --- ROUTES COMMANDES CLIENT ---
@app.route("/api/orders", methods=["POST"])
@client_required
def create_order():
    data = get_json_object()
    items = data.get("items", [])
    if not items:
        return jsonify({"error": "Le panier est vide."}), 400
    required_customer = ("customer_name", "customer_phone", "delivery_address")
    if any(not str(data.get(field, "")).strip() for field in required_customer):
        return jsonify({"error": "Nom, telephone et adresse sont obligatoires."}), 400
    if not isinstance(items, list):
        return jsonify({"error": "Format du panier invalide."}), 400

    order_code = f"CMD-{random.randint(1000, 9999)}"
    conn = get_db_connection()
    cur = conn.cursor()

    try:
        total_amount = 0
        validated_items = []

        for item in items:
            if not isinstance(item, dict):
                conn.rollback()
                return jsonify({"error": "Article invalide."}), 400
            try:
                product_id = int(item["product_id"])
                quantity = int(item["quantity"])
            except (KeyError, TypeError, ValueError):
                conn.rollback()
                return jsonify({"error": "Article invalide."}), 400
            if quantity <= 0:
                conn.rollback()
                return jsonify({"error": "La quantite doit etre superieure a zero."}), 400
            cur.execute("SELECT id, name, price, stock_quantity FROM products WHERE id = %s AND is_active = TRUE FOR UPDATE;", (product_id,))
            product = cur.fetchone()
            if not product or product["stock_quantity"] < quantity:
                conn.rollback()
                return jsonify({"error": f"Stock insuffisant pour {product['name'] if product else 'un produit'}."}), 400

            line_total = float(product["price"]) * quantity
            total_amount += line_total
            validated_items.append((product["id"], product["name"], quantity, product["price"]))

        cur.execute(
            """
            INSERT INTO orders (order_code, user_id, customer_name, customer_phone, delivery_address, notes, total_amount)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            RETURNING id, order_code, total_amount, created_at;
            """,
            (order_code, request.user_id, data["customer_name"], data["customer_phone"], data["delivery_address"], data.get("notes", ""), total_amount)
        )
        order = cur.fetchone()

        for prod_id, prod_name, qty, unit_price in validated_items:
            cur.execute(
                "INSERT INTO order_items (order_id, product_id, product_name, quantity, unit_price) VALUES (%s, %s, %s, %s, %s);",
                (order["id"], prod_id, prod_name, qty, unit_price)
            )
            cur.execute("UPDATE products SET stock_quantity = stock_quantity - %s WHERE id = %s;", (qty, prod_id))

        conn.commit()
    except Exception as e:
        conn.rollback()
        return jsonify({"error": str(e)}), 500
    finally:
        cur.close()
        conn.close()
    return jsonify({"message": "Commande enregistrée !", "order": order}), 201

@app.route("/api/my/orders", methods=["GET"])
@client_required
def get_my_orders():
    conn = get_db_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            """
            SELECT id, order_code, status, total_amount, created_at
            FROM orders
            WHERE user_id = %s
            ORDER BY created_at DESC;
            """,
            (request.user_id,)
        )
        orders = cur.fetchall()
        cur.close()
        return jsonify(orders), 200
    except Exception:
        app.logger.exception("Erreur lors du chargement des commandes du client")
        return jsonify({"error": "Impossible de charger vos commandes pour le moment."}), 500
    finally:
        conn.close()

@app.route("/api/orders/<string:order_code>", methods=["GET"])
def get_order_by_code(order_code):
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("SELECT * FROM orders WHERE order_code = %s;", (order_code,))
    order = cur.fetchone()
    if not order:
        cur.close()
        conn.close()
        return jsonify({"error": "Commande introuvable."}), 404

    cur.execute("SELECT * FROM order_items WHERE order_id = %s;", (order["id"],))
    order["items"] = cur.fetchall()
    cur.close()
    conn.close()
    return jsonify(order), 200

# --- DASHBOARD & HISTORIQUE COMPLET (ADMIN) ---
@app.route("/api/admin/dashboard", methods=["GET"])
@admin_required
def get_admin_dashboard():
    conn = get_db_connection()
    cur = conn.cursor()

    cur.execute("SELECT COALESCE(SUM(total_amount), 0) AS revenue FROM orders WHERE status != 'annulee';")
    revenue = cur.fetchone()["revenue"]

    cur.execute("SELECT COUNT(*) AS pending FROM orders WHERE status = 'en_attente';")
    pending_orders = cur.fetchone()["pending"]

    cur.execute("SELECT * FROM products WHERE stock_quantity <= low_stock_threshold AND is_active = TRUE;")
    low_stock_products = cur.fetchall()

    cur.execute("SELECT * FROM orders ORDER BY created_at DESC;")
    all_orders = cur.fetchall()

    cur.close()
    conn.close()
    return jsonify({
        "revenue": float(revenue),
        "pending_orders": pending_orders,
        "low_stock_products": low_stock_products,
        "orders": all_orders
    }), 200

@app.route("/api/admin/orders/<int:order_id>/status", methods=["PUT"])
@admin_required
def update_order_status(order_id):
    data = get_json_object()
    allowed_statuses = {"en_attente", "confirmee", "en_livraison", "livree", "annulee"}
    new_status = data.get("status")
    if new_status not in allowed_statuses:
        return jsonify({"error": "Statut de commande invalide."}), 400
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("UPDATE orders SET status = %s WHERE id = %s RETURNING *;", (new_status, order_id))
    updated = cur.fetchone()
    conn.commit()
    cur.close()
    conn.close()
    return jsonify(updated), 200

if __name__ == "__main__":
    app.run(debug=True, port=5000)