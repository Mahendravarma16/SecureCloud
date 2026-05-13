from flask import Flask, render_template
from config import Config
from models import db, User
from flask_login import LoginManager

def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)

    # Initialize extensions
    db.init_app(app)

    # Initialize Login Manager
    login_manager = LoginManager()
    login_manager.login_view = 'auth.login'
    login_manager.init_app(app)

    @login_manager.user_loader
    def load_user(user_id):
        # We need to eagerly load the role so we can check permissions easily
        return User.query.options(db.joinedload(User.role)).get(int(user_id))

    # Register Blueprints
    from auth import auth as auth_blueprint
    app.register_blueprint(auth_blueprint)

    from upload import upload_bp
    app.register_blueprint(upload_bp)

    from admin import admin_bp
    app.register_blueprint(admin_bp)

    # Create tables if they don't exist
    with app.app_context():
        db.create_all()
        
        # Database Seeding: Initialize Default Roles
        from models import Role
        default_roles = ['Admin', 'User', 'Guest']
        for role_name in default_roles:
            role = Role.query.filter_by(name=role_name).first()
            if not role:
                new_role = Role(name=role_name)
                db.session.add(new_role)
        db.session.commit()

    from permissions import role_required
    from flask_login import login_required

    @app.route('/admin_dashboard')
    @login_required
    @role_required('Admin')
    def admin_dashboard():
        return "Welcome to the Admin Dashboard! You have full access. (Phase 6 RBAC works!)"

    @app.route('/user_dashboard')
    @login_required
    @role_required('Admin', 'User')
    def user_dashboard():
        return "Welcome to the User Dashboard! You have limited access. (Phase 6 RBAC works!)"

    @app.route('/')
    def index():
        return render_template('index.html')

    return app

if __name__ == '__main__':
    app = create_app()
    app.run(debug=True)
