from flask_login import UserMixin

# --- User 类 (Flask-Login 需要) ---
# UserMixin 提供了 is_authenticated, is_active 等
class User(UserMixin):
    def __init__(self, id, username, phone_number, email):
        self.id = id
        self.username = username
        self.phone_number = phone_number
        self.email = email
    
    # (user_loader 在 app.py 中定义)