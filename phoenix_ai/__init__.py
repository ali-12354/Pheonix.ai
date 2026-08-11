from pathlib import Path

from flask import Flask, jsonify, render_template, request
from flask_limiter.errors import RateLimitExceeded

from .config import Config
from .extensions import TALISMAN_OPTIONS, csrf, db, limiter, login_manager, talisman
from .models import User
from .routes.admin import admin_bp
from .routes.api import api_bp
from .routes.chat import chat_bp
from .routes.auth import auth_bp
from .routes.webhooks import webhooks_bp
from .routes.web import web_bp


@login_manager.user_loader
def load_user(user_id: str) -> User | None:
    if not user_id:
        return None
    return db.session.get(User, int(user_id))


def create_app(config_object: type[Config] = Config) -> Flask:
    base_dir = Path(__file__).resolve().parent.parent
    app = Flask(
        __name__,
        instance_relative_config=True,
        template_folder=str(base_dir / "templates"),
        static_folder=str(base_dir / "static"),
    )
    app.config.from_object(config_object)

    db.init_app(app)
    login_manager.init_app(app)
    login_manager.login_view = "auth.login"
    csrf.init_app(app)
    limiter.init_app(app)
    talisman.init_app(app, **TALISMAN_OPTIONS)

    @app.errorhandler(RateLimitExceeded)
    def handle_rate_limit(error: RateLimitExceeded):
        message = "Limit reached. You can send up to 20 requests per hour. Please try again later."
        retry_after = getattr(error, "retry_after", None)
        if request.path.startswith(("/chat/analyze", "/api/")) or request.is_json:
            response = jsonify(error=message, rate_limited=True, retry_after=retry_after)
            response.status_code = 429
            return response
        return render_template("chat.html", rate_limit_message=message), 429

    app.register_blueprint(auth_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(chat_bp)
    app.register_blueprint(webhooks_bp)
    app.register_blueprint(web_bp)
    app.register_blueprint(api_bp, url_prefix="/api/v1")

    with app.app_context():
        db.create_all()

    return app
