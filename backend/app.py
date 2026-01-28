from flask import Flask, request, jsonify
from flask_pymongo import PyMongo
from flask_bcrypt import Bcrypt
import jwt
import datetime
from dotenv import load_dotenv
import os

load_dotenv()

app = Flask(__name__)
app.config["MONGO_URI"] = os.getenv("MONGO_URI")
app.config["SECRET_KEY"] = os.getenv("SECRET_KEY")  # JWT secret

mongo = PyMongo(app)
bcrypt = Bcrypt(app)

# ---------------- AUTH ---------------- #

@app.route('/auth/signup', methods=['POST'])
def signup():
    data = request.get_json()
    name = data['name']
    email = data['email']
    password = data['password']

    if mongo.db.users.find_one({"email": email}):
        return jsonify({"msg": "User already exists"}), 400

    pw_hash = bcrypt.generate_password_hash(password).decode('utf-8')
    mongo.db.users.insert_one({"name": name, "email": email, "password": pw_hash})
    return jsonify({"msg": "User created successfully"}), 201

@app.route('/auth/login', methods=['POST'])
def login():
    data = request.get_json()
    email = data['email']
    password = data['password']

    user = mongo.db.users.find_one({"email": email})
    if not user or not bcrypt.check_password_hash(user['password'], password):
        return jsonify({"msg": "Invalid credentials"}), 401

    token = jwt.encode(
        {"email": email, "exp": datetime.datetime.utcnow() + datetime.timedelta(hours=2)},
        app.config["SECRET_KEY"],
        algorithm="HS256"
    )
    return jsonify({"access_token": token})

# ---------------- DASHBOARD ---------------- #

@app.route('/dashboard', methods=['GET'])
def dashboard():
    videos = list(mongo.db.videos.find({}, {"_id": 0}))
    return jsonify(videos)

# ---------------- RUN ---------------- #
if __name__ == "__main__":
    app.run(debug=True)
