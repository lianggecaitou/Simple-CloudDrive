from flask import Flask, jsonify
from flask_cors import CORS
import pymysql # <-- 只是为了捕获错误
from config import SECRET_KEY

# 导入我们的组件
from db import get_db_connection
from models import User
from extensions import login_manager
from user_routes import auth_bp
from file_routes import file_bp
from share_routes import share_bp 

def create_app():
    """
    使用“应用工厂”模式创建 Flask app
    """
    app = Flask(__name__)
    
    # --- 1. 配置 App ---
    # 从 config.py 加载配置
    app.config.from_pyfile('config.py') 
    # 你也可以直接设置, 但从文件加载更好
    # app.secret_key = SECRET_KEY 

    # --- 2. 初始化扩展 ---
    CORS(app, supports_credentials=True) # 允许跨域和 cookie
    login_manager.init_app(app)          # 初始化 Flask-Login

    # --- 3. 注册蓝图 (Blueprints) ---
    # 这就是我们“插入”用户和文件路由的地方
    app.register_blueprint(auth_bp)
    app.register_blueprint(file_bp)
    app.register_blueprint(share_bp) 

    # --- 4. 配置 user_loader (必须在 app 上下文中) ---
    # Flask-Login 使用这个函数从 session 中加载用户
    @login_manager.user_loader
    def load_user(user_id):
        conn = None
        try:
            conn = get_db_connection()
            cursor = conn.cursor() 
            cursor.execute("SELECT id, username, phone_number, email FROM users WHERE id = %s", (int(user_id),))
            user_data = cursor.fetchone()
            
            if user_data:
                return User(
                    id=user_data['id'],
                    username=user_data['username'],
                    phone_number=user_data['phone_number'],
                    email=user_data['email']
                )
            return None
        except Exception as e:
            print(f"Error loading user {user_id}: {e}")
            return None
        finally:
            if conn:
                conn.close()

    # --- 5. 保留根路径 (或其他非蓝图路由) ---
    @app.route('/')
    def home():
        return '''
        <h1>云盘 API 服务器 (已重构)</h1>
        <p>可用接口:</p>
        <ul>
            <li>POST /api/register - 用户注册</li>
            <li>POST /api/login - 用户登录</li>
            <li>POST /api/logout - 用户登出</li>
            <li>GET /api/user/&lt;id&gt; - 获取用户信息</li>
            <li>POST /api/check_hash - 检查文件Hash</li>
            <li>POST /upload - 上传文件</li>
            <li>POST /api/shares - (新) 创建分享</li>
            <li>GET /api/shares/&lt;code&gt; - (新) 获取分享信息</li>
            <li>POST /api/shares/verify - (新) 验证提取码</li>
            <li>GET /api/shares/download/&lt;code&gt; - (新) 下载分享</li>
            <li>GET /api/download/<int:user_file_id>; 下载自己的文件</li>
        </ul>
        '''
        
    return app

# --- 启动服务器 ---
if __name__ == '__main__':
    app = create_app()
    print("正在启动服务器...")
    print("访问 http://localhost:5000")
    app.run(debug=True, host='0.0.0.0', port=5000)