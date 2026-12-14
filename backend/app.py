import os
import random
import datetime
import base64
import binascii
import json
from functools import wraps
import psycopg2
from psycopg2.extras import RealDictCursor
import jwt
from werkzeug.security import check_password_hash
from werkzeug.exceptions import RequestEntityTooLarge
from flask import Flask, request, jsonify, redirect, render_template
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
    return psycopg2.connect(DATABASE_URL, cursor_factory=RealDictCursor, connect_timeout=8)

def get_json_object():
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}

@app.route("/api/ping", methods=["GET"])
def ping_database():
    conn = None
    try:
        conn = get_db_connection()
        with conn.cursor() as cur:
            cur.execute("SELECT 1;")
            cur.fetchone()
        return jsonify({"status": "ok"}), 200
    except psycopg2.Error as error:
        app.logger.warning("Database ping failed: %s", error)
        return jsonify({"error": "Base de données temporairement indisponible."}), 503
    finally:
        if conn:
            conn.close()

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

# --- ROUTES DES PAGES HTML (SÉPARATION CLIENT / VENDEUR) ---
@app.route("/")
def page_boutique():
    return render_template("boutique.html", page="catalogue")

@app.route("/panier")
def page_panier():
    return render_template("boutique.html", page="cart")

@app.route("/mes-commandes")
def page_mes_commandes():
    return redirect("/")

@app.route("/connexion")
def page_legacy_login():
    return redirect("/")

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
    return jsonify({"error": "La création de comptes clients est désactivée."}), 403

@app.route("/api/login", methods=["POST"])
def login():
    data = get_json_object()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    if not email or not password:
        return jsonify({"error": "Email et mot de passe requis."}), 400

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

    if user["role"] != "admin":
        return jsonify({"error": "Seul un compte administrateur peut se connecter."}), 403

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
    cur.execute(
        """
        SELECT id, name, category, unit, price, stock_quantity, low_stock_threshold,
               image_url, description, extra_images
        FROM products
        WHERE is_active = TRUE
        ORDER BY created_at DESC;
        """
    )
    products = cur.fetchall()
    for product in products:
        stored_images = product.get("extra_images")
        if isinstance(stored_images, str):
            try:
                stored_images = json.loads(stored_images)
            except json.JSONDecodeError:
                stored_images = []
        if not isinstance(stored_images, list):
            stored_images = []
        images = [image for image in stored_images if isinstance(image, str) and image][:5]
        if not images and product.get("image_url"):
            images = [product["image_url"]]
        product["images"] = images
        product.pop("extra_images", None)
    cur.close()
    conn.close()
    return jsonify(products), 200

@app.route("/api/products", methods=["POST"])
@admin_required
def add_product():
    data = request.form if request.mimetype == "multipart/form-data" else get_json_object()
    image_files = request.files.getlist("images")
    if not image_files:
        image_files = request.files.getlist("image")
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
    images = data.get("images")
    if isinstance(images, str):
        try:
            images = json.loads(images)
        except json.JSONDecodeError:
            return jsonify({"error": "La liste des images doit être un tableau JSON valide."}), 400
    if image_files:
        image_files = [image_file for image_file in image_files if image_file.filename]
        if len(image_files) > 5:
            return jsonify({"error": "Vous pouvez envoyer 5 photos maximum par produit."}), 400
        images = []
        for image_file in image_files:
            image_data = image_file.read()
            if len(image_data) > MAX_IMAGE_SIZE:
                return jsonify({"error": "Une image dépasse la limite de 4,5 Mo."}), 413
            image_mime_type = get_image_mime_type(image_data)
            if not image_mime_type:
                return jsonify({"error": "Chaque fichier doit être une image JPG, PNG, WEBP ou GIF valide."}), 400
            images.append(f"data:{image_mime_type};base64,{base64.b64encode(image_data).decode('ascii')}")
    elif images is None:
        images = [image_url] if isinstance(image_url, str) and image_url else []
    if not isinstance(images, list) or not 1 <= len(images) <= 5:
        return jsonify({"error": "Sélectionnez entre 1 et 5 photos pour le produit."}), 400
    total_encoded_size = sum(
        len(image) for image in images
        if isinstance(image, str) and image.startswith("data:")
    )
    if total_encoded_size > 1_000_000:
        return jsonify({"error": "Le poids total des images compressées dépasse 1 Mo."}), 413
    for image in images:
        if not isinstance(image, str) or not image:
            return jsonify({"error": "Le format d’une image est invalide."}), 400
        if image.startswith("data:"):
            if len(image) > 350_000:
                return jsonify({"error": "Image trop volumineuse après compression"}), 413
            try:
                data_url_header, encoded_image = image.split(",", 1)
                image_mime_type, encoding = data_url_header[5:].split(";", 1)
                image_data = base64.b64decode(encoded_image, validate=True)
            except (ValueError, binascii.Error):
                return jsonify({"error": "Une image encodée n’est pas une Data URL valide."}), 400
            if (
                encoding != "base64"
                or get_image_mime_type(image_data) != image_mime_type
                or len(image_data) > MAX_IMAGE_SIZE
            ):
                return jsonify({"error": "Une Data URL ne contient pas une image valide ou dépasse la taille maximale."}), 400
    image_url = images[0]
    extra_images = json.dumps(images)

    conn = None
    cur = None
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        if image_url.startswith("data:image/"):
            cur.execute(
                """
                SELECT column_name, data_type
                FROM information_schema.columns
                WHERE table_schema = current_schema()
                  AND table_name = 'products'
                  AND column_name IN ('image_url', 'extra_images');
                """
            )
            image_columns = {column["column_name"]: column["data_type"] for column in cur.fetchall()}
            if image_columns.get("image_url") != "text" or image_columns.get("extra_images") != "text":
                raise ValueError("Les colonnes products.image_url et products.extra_images doivent être de type TEXT dans Neon.")
        cur.execute(
            """
            INSERT INTO products (name, description, category, unit, price, stock_quantity, low_stock_threshold, image_url, extra_images)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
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
                image_url,
                extra_images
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
    product_name = data["name"]
    if not isinstance(product_name, str) or not product_name.strip():
        return jsonify({"error": "Le nom du produit est invalide."}), 400
    if data["category"] not in ("Céréale", "Huile", "Légume", "Autres"):
        return jsonify({"error": "Catégorie invalide."}), 400
    try:
        price = float(data["price"])
        stock_quantity = int(data["stock_quantity"])
    except (TypeError, ValueError):
        return jsonify({"error": "Prix ou stock invalide."}), 400
    if price < 0 or stock_quantity < 0:
        return jsonify({"error": "Prix et stock doivent etre positifs."}), 400
    images = data.get("images")
    image_url = None
    extra_images = None
    if images is not None:
        if isinstance(images, str):
            try:
                images = json.loads(images)
            except json.JSONDecodeError:
                return jsonify({"error": "La liste des images doit être un tableau JSON valide."}), 400
        if not isinstance(images, list) or not 1 <= len(images) <= 5:
            return jsonify({"error": "Sélectionnez entre 1 et 5 photos pour le produit."}), 400
        for image in images:
            if not isinstance(image, str) or not image:
                return jsonify({"error": "Le format d’une image est invalide."}), 400
            if image.startswith("data:"):
                try:
                    data_url_header, encoded_image = image.split(",", 1)
                    image_mime_type, encoding = data_url_header[5:].split(";", 1)
                    image_data = base64.b64decode(encoded_image, validate=True)
                except (ValueError, binascii.Error):
                    return jsonify({"error": "Une image encodée n’est pas une Data URL valide."}), 400
                if (
                    encoding != "base64"
                    or get_image_mime_type(image_data) != image_mime_type
                    or len(image_data) > MAX_IMAGE_SIZE
                ):
                    return jsonify({"error": "Une Data URL ne contient pas une image valide ou dépasse la taille maximale."}), 400
        image_url = images[0]
        extra_images = json.dumps(images)

    description = data.get("description") if "description" in data else None
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute(
        """
        UPDATE products
        SET name = %s, category = %s, unit = %s, price = %s, stock_quantity = %s,
            description = COALESCE(%s, description),
            image_url = COALESCE(%s, image_url),
            extra_images = COALESCE(%s, extra_images)
        WHERE id = %s
        RETURNING *;
        """,
        (
            product_name.strip(),
            data["category"],
            data["unit"],
            price,
            stock_quantity,
            description,
            image_url,
            extra_images,
            product_id
        )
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

# --- ROUTES DE COMMANDE ---
@app.route("/api/orders", methods=["POST"])
def create_order():
    data = get_json_object()
    items = data.get("items", [])
    if not isinstance(items, list):
        return jsonify({"error": "Format du panier invalide."}), 400
    if not items:
        return jsonify({"error": "Le panier est vide."}), 400
    customer_name = str(data.get("customer_name") or "").strip()
    if not customer_name:
        return jsonify({"error": "Le nom du client est obligatoire."}), 400

    idempotency_key = str(data.get("idempotency_key") or "").strip().lower()
    if idempotency_key and (
        len(idempotency_key) != 12
        or any(character not in "0123456789abcdef" for character in idempotency_key)
    ):
        return jsonify({"error": "Identifiant de commande invalide."}), 400
    order_code = f"CMD-{idempotency_key.upper()}" if idempotency_key else f"CMD-{random.randint(1000, 9999)}"
    conn = get_db_connection()
    cur = conn.cursor()

    try:
        if idempotency_key:
            cur.execute("SELECT pg_advisory_xact_lock(hashtext(%s)::bigint);", (order_code,))
            cur.execute(
                "SELECT order_code, total_amount, created_at FROM orders WHERE order_code = %s;",
                (order_code,)
            )
            existing_order = cur.fetchone()
            if existing_order:
                conn.commit()
                return jsonify({"message": "Commande déjà enregistrée !", "order": existing_order}), 200

        total_amount = 0
        validated_items = []
        requested_quantities = {}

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
            requested_quantities[product_id] = requested_quantities.get(product_id, 0) + quantity

        for product_id, quantity in sorted(requested_quantities.items()):
            cur.execute(
                "SELECT id, name, price, stock_quantity FROM products WHERE id = %s AND is_active = TRUE FOR UPDATE;",
                (product_id,)
            )
            product = cur.fetchone()
            if not product:
                conn.rollback()
                return jsonify({"error": "Un produit de la commande n’est plus disponible."}), 400
            cur.execute(
                """
                SELECT COALESCE(SUM(oi.quantity), 0) AS reserved_quantity
                FROM order_items oi
                JOIN orders o ON o.id = oi.order_id
                WHERE oi.product_id = %s
                  AND o.status = 'en_attente'
                  AND o.stock_deducted = FALSE;
                """,
                (product_id,)
            )
            reserved_quantity = cur.fetchone()["reserved_quantity"]
            available_quantity = int(product["stock_quantity"]) - int(reserved_quantity)
            if available_quantity < quantity:
                conn.rollback()
                return jsonify({"error": f"Stock insuffisant pour {product['name']}."}), 400

            line_total = float(product["price"]) * quantity
            total_amount += line_total
            validated_items.append((product["id"], product["name"], quantity, product["price"]))

        cur.execute(
            """
            INSERT INTO orders (order_code, user_id, customer_name, customer_phone, delivery_address, notes, total_amount, stock_deducted)
            VALUES (%s, NULL, %s, %s, %s, %s, %s, FALSE)
            RETURNING id, order_code, total_amount, created_at;
            """,
            (
                order_code,
                customer_name,
                "",
                "",
                data.get("notes", ""),
                total_amount
            )
        )
        order = cur.fetchone()

        for prod_id, prod_name, qty, unit_price in validated_items:
            cur.execute(
                "INSERT INTO order_items (order_id, product_id, product_name, quantity, unit_price) VALUES (%s, %s, %s, %s, %s);",
                (order["id"], prod_id, prod_name, qty, unit_price)
            )

        conn.commit()
    except Exception as e:
        conn.rollback()
        return jsonify({"error": str(e)}), 500
    finally:
        cur.close()
        conn.close()
    return jsonify({"message": "Commande enregistrée !", "order": order}), 201

@app.route("/api/orders/<string:order_code>", methods=["GET"])
def get_order_by_code(order_code):
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute(
        "SELECT id, order_code, customer_name, notes, total_amount, status, created_at FROM orders WHERE order_code = %s;",
        (order_code,)
    )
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

    cur.execute(
        "SELECT id, order_code, customer_name, total_amount, status, created_at FROM orders ORDER BY created_at DESC;"
    )
    all_orders = cur.fetchall()
    order_items_by_order = {order["id"]: [] for order in all_orders}
    if order_items_by_order:
        cur.execute(
            """
            SELECT order_id, product_name, quantity, unit_price
            FROM order_items
            WHERE order_id = ANY(%s)
            ORDER BY order_id, product_name;
            """,
            (list(order_items_by_order),)
        )
        for item in cur.fetchall():
            order_items_by_order[item["order_id"]].append(item)
    for order in all_orders:
        order["items"] = order_items_by_order[order["id"]]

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
    conn = None
    cur = None
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT * FROM orders WHERE id = %s FOR UPDATE;", (order_id,))
        order = cur.fetchone()
        if not order:
            conn.rollback()
            return jsonify({"error": "Commande introuvable."}), 404

        should_deduct_stock = new_status in {"confirmee", "en_livraison", "livree"}
        already_deducted = bool(order["stock_deducted"])
        if should_deduct_stock != already_deducted:
            cur.execute(
                """
                SELECT product_id, SUM(quantity) AS quantity
                FROM order_items
                WHERE order_id = %s AND product_id IS NOT NULL
                GROUP BY product_id
                ORDER BY product_id;
                """,
                (order_id,)
            )
            order_items = cur.fetchall()
            for item in order_items:
                product_id = item["product_id"]
                quantity = int(item["quantity"])
                cur.execute(
                    "SELECT id, name, stock_quantity FROM products WHERE id = %s FOR UPDATE;",
                    (product_id,)
                )
                product = cur.fetchone()
                if not product:
                    conn.rollback()
                    return jsonify({"error": "Un produit de cette commande est introuvable; le stock n’a pas été modifié."}), 409

                if should_deduct_stock:
                    cur.execute(
                        """
                        SELECT COALESCE(SUM(oi.quantity), 0) AS reserved_quantity
                        FROM order_items oi
                        JOIN orders o ON o.id = oi.order_id
                        WHERE oi.product_id = %s
                          AND o.status = 'en_attente'
                          AND o.stock_deducted = FALSE
                          AND o.id <> %s;
                        """,
                        (product_id, order_id)
                    )
                    reserved_quantity = int(cur.fetchone()["reserved_quantity"])
                    available_quantity = int(product["stock_quantity"]) - reserved_quantity
                    if available_quantity < quantity:
                        conn.rollback()
                        return jsonify({
                            "error": f"Stock insuffisant pour confirmer {product['name']} : {available_quantity} disponible(s), {quantity} requis."
                        }), 409
                    cur.execute(
                        "UPDATE products SET stock_quantity = stock_quantity - %s WHERE id = %s;",
                        (quantity, product_id)
                    )
                else:
                    cur.execute(
                        "UPDATE products SET stock_quantity = stock_quantity + %s WHERE id = %s;",
                        (quantity, product_id)
                    )

        cur.execute(
            "UPDATE orders SET status = %s, stock_deducted = %s WHERE id = %s RETURNING *;",
            (new_status, should_deduct_stock, order_id)
        )
        updated = cur.fetchone()
        conn.commit()
        return jsonify(updated), 200
    except Exception as error:
        if conn:
            try:
                conn.rollback()
            except Exception:
                app.logger.exception("Impossible d’annuler la mise à jour du statut de commande.")
        app.logger.exception("Erreur lors de la mise à jour du statut de commande")
        return jsonify({"error": str(error)}), 500
    finally:
        if cur:
            try:
                cur.close()
            except Exception:
                app.logger.exception("Impossible de fermer le curseur après la mise à jour du statut.")
        if conn:
            try:
                conn.close()
            except Exception:
                app.logger.exception("Impossible de fermer la connexion après la mise à jour du statut.")

if __name__ == "__main__":
    app.run(debug=True, port=5000)