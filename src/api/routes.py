"""
This module takes care of starting the API Server, Loading the DB and Adding the endpoints
"""
from flask import Blueprint, jsonify, request
from flask_jwt_extended import (
    create_access_token,
    get_jwt_identity,
    jwt_required
)

from api.models import db, User
from api.utils import APIException


api = Blueprint("api", __name__)


def get_json_payload():
    return request.get_json(silent=True) or {}


def build_auth_response(user, status_code, message):
    access_token = create_access_token(identity=str(user.id))
    return jsonify({
        "message": message,
        "access_token": access_token,
        "user": user.serialize()
    }), status_code


def get_current_user():
    identity = get_jwt_identity()
    if identity is None:
        raise APIException("Missing user identity in token", status_code=401)

    try:
        user_id = int(identity)
    except (TypeError, ValueError) as error:
        raise APIException("Invalid token identity", status_code=401) from error

    user = db.session.get(User, user_id)
    if user is None:
        raise APIException("Authenticated user was not found", status_code=404)

    return user


def validate_credentials(payload):
    email = payload.get("email", "").strip().lower()
    password = payload.get("password", "")

    if "@" not in email:
        raise APIException("Please provide a valid email address", status_code=400)

    if len(password) < 6:
        raise APIException("Password must contain at least 6 characters", status_code=400)

    return email, password


@api.route("/signup", methods=["POST"])
def register():
    data = get_json_payload()
    email, password = validate_credentials(data)

    existing_user = User.query.filter_by(email=email).one_or_none()
    if existing_user is not None:
        raise APIException("Ya existe un usuario con este email", status_code=409)

    new_user = User(
        email=email,
        is_active=True
    )
    new_user.set_password(password)

    db.session.add(new_user)
    db.session.commit()

    return build_auth_response(new_user, 201, "Usuario creado correctamente")

@api.route("/login", methods=["POST"])
def login():
    data = get_json_payload()
    email, password = validate_credentials(data)

    user = User.query.filter_by(email=email).one_or_none()
    if user is None or not user.check_password(password):
        raise APIException("Email o contraseña incorrecto", status_code=401)

    return build_auth_response(user, 200, "Logueado correctamente")

@api.route("/private", methods=["POST"])
@jwt_required
def private():
    user = get_current_user()

    return jsonify({"message": "Acceso permitido"}), 200