from flask import Flask, jsonify, request, g
from pymongo import MongoClient
from bcrypt import hashpw, gensalt, checkpw
import jwt
import time
from functools import wraps

app = Flask(__name__)

client = MongoClient('mongodb+srv://vu241fa04a72_db_user:sandeep@cluster0.pck3mtl.mongodb.net/?appName=Cluster0')
db = client["jwt"]
user_collections = db["users"]

app.config["SECRET_KEY"] = "iamsuperman"


# Authentication decorator
def require_auth(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        auth_header = request.headers.get("Authorization", "")

        if not auth_header.startswith("Bearer "):
            return jsonify({"error": "Missing or invalid authorization header"}), 401

        token = auth_header.split(" ")[1]

        claims = jwt.decode(
            token,
            app.config["SECRET_KEY"],
            algorithms=["HS256"]
        )

        g.user_claims = claims
        return f(*args, **kwargs)

    return decorated_function


def role_auth(req_role):
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):   
            user_role = g.user_claims.get("role")

            if user_role != req_role:
                return jsonify({"message": "Access Denied"})

            return f(*args, **kwargs)

        return decorated   

    return decorator


@app.route("/signup", methods=["POST"])
def signup():
    data = request.get_json()
    user = data.get("email")

    # user_collections.find_one({"email": user})
    # if not user:
    #     return "Already registered"

    hashed_pass = hashpw(
        data.get("password").encode('utf-8'),
        gensalt()
    )

    new_user = {
        "name": data.get("name"),
        "email": data.get("email"),
        "password": hashed_pass,
        "role": data.get("role", "user")   
    }

    user_collections.insert_one(new_user)
    return "User registered succesfully!"


@app.route("/login", methods=["POST"])
def login():
    data = request.get_json()
    email = data.get("email")
    password = data.get("password")

    user = user_collections.find_one({"email": email})

    if not user:
        return jsonify({"error": "Invalid user!"})

    matched_pass = checkpw(
        password.encode("utf-8"),
        user["password"]
    )

    if not matched_pass:
        return jsonify({"error": "Invalid password!"})

    payload = {
        "name": user["name"],
        "email": email,
        "role": user["role"],   
        "exp": int(time.time()) + 360000
    }

    token = jwt.encode(
        payload,
        app.config['SECRET_KEY'],
        algorithm="HS256"
    )

    return jsonify({
        "message": "Login succesfull!",
        "token": token
    })


@app.route('/profile')
@require_auth
@role_auth("admin")
def profile():
    name = g.user_claims.get("name")
    return jsonify({
        "message": "Welcome to profile",
        "name": name
    })


if __name__ == '__main__':
    app.run(debug=True)