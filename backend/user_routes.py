from flask import Blueprint, request, jsonify,session,current_app
from flask_login import (
    login_user, 
    logout_user, 
    login_required, 
    current_user
)
import pymysql
import hashlib
import secrets
from db import get_db_connection # <-- 从 db.py 导入
from models import User         # <-- 从 models.py 导入
import time

# 1. 创建一个用户认证蓝图
auth_bp = Blueprint('auth_bp', __name__)
# --- 全局变量，用于记录请求时间戳 ---
# 在实际生产环境中，这应该放在 Redis 里，但在演示项目中全局变量即可
REQUEST_TIMESTAMPS = []

# --- 密码哈希 (移到这里) ---
def hash_password(password):
    """使用SHA256对密码进行哈希处理"""
    salt = secrets.token_hex(16)
    hash_bytes = hashlib.pbkdf2_hmac(
        'sha256', password.encode('utf-8'), salt.encode('utf-8'), 100000
    )
    hash_hex = hash_bytes.hex()
    return f"{salt}:{hash_hex}"

def verify_password(stored_password, provided_password):
    """验证密码"""
    salt, hash_hex = stored_password.split(':')
    hash_bytes = hashlib.pbkdf2_hmac(
        'sha256', provided_password.encode('utf-8'), salt.encode('utf-8'), 100000
    )
    return hash_bytes.hex() == hash_hex

# --- 认证 API (现在使用 @auth_bp.route) ---

@auth_bp.route('/api/register', methods=['POST'])
def register():
    conn = None 
    try:
        data = request.get_json()
        if not data:
            return jsonify({'status': 'error', 'message': '无效的JSON输入'}), 400

        username = data.get('username')
        password = data.get('password')
        phone_number = data.get('phoneNumber') 
        email = data.get('email') 

        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT id FROM users WHERE username = %s", (username,))
        
        if cursor.fetchone():
            return jsonify({'status': 'error', 'message': '用户已经存在'}), 400

        hashed_password = hash_password(password)
        cursor.execute("""
            INSERT INTO users (username, password_hash, phone_number, email)
            VALUES (%s, %s, %s, %s)
        """, (username, hashed_password, phone_number, email))
        
        user_id = cursor.lastrowid
        conn.commit()

        print(f"新用户注册: {username}, ID: {user_id}")

        return jsonify({
            'status': 'success', 
            'message': '注册成功',
            'userId': user_id,
            'user': {
                'id': user_id, 'username': username,
                'phoneNumber':phone_number, 'email': email
            }
        }), 201

    except pymysql.Error as e:
        if conn: conn.rollback()
        print(f"数据库错误: {e}")
        return jsonify({'status': 'error', 'message': '数据库操作失败'}), 500
    except Exception as e:
        if conn: conn.rollback()
        print(f"注册出错: {e}")
        return jsonify({'status': 'error', 'message': str(e)}), 500
    finally:
        if conn: conn.close()

@auth_bp.route('/api/login', methods=['POST'])
def login():
    conn = None
    try:
        data = request.get_json()
        if not data:
            return jsonify({'status': 'error', 'message': '无效的JSON输入'}), 400
        
        username = data.get('username')
        password = data.get('password')
        
        if not username or not password:
            return jsonify({'status': 'error', 'message': '用户名和密码是必填的'}), 400

        conn = get_db_connection()
        cursor = conn.cursor() 
        cursor.execute("""
            SELECT id, username, password_hash, phone_number, email 
            FROM users WHERE username = %s
        """, (username,))
        
        user_record = cursor.fetchone() 
        if not user_record:
            return jsonify({'status': 'error', 'message': '用户不存在'}), 400
        
        stored_hash = user_record['password_hash']
        if not verify_password(stored_hash, password):
            return jsonify({'status': 'error', 'message': '密码不正确'}), 400
        
        # 1. 创建 User 对象
        user_to_login = User(
            id=user_record['id'],
            username=user_record['username'],
            phone_number=user_record['phone_number'],
            email=user_record['email']
        )
        # 2. "记住" 用户
        login_user(user_to_login) 
        
        return jsonify({
            'status': 'success',
            'message': '登录成功',
            'user': {
                'id': user_record['id'],
                'username': user_record['username'],
                'phoneNumber': user_record['phone_number'],
                'email': user_record['email']
            }
        }), 200

    except pymysql.Error as e:
        print(f"数据库错误: {e}")
        return jsonify({'status': 'error', 'message': '数据库操作失败'}), 500
    except Exception as e:
        print(f"登录出错: {e}")
        return jsonify({'status': 'error', 'message': str(e)}), 500
    finally:
        if conn: conn.close()

@auth_bp.route('/api/logout', methods=['POST'])
@login_required # 必须登录才能登出
def logout():
    logout_user() # 清除 session 中的用户信息
    return jsonify({'status': 'success', 'message': '登出成功'}), 200

@auth_bp.route('/api/user/<int:user_id>', methods=['GET'])
@login_required # 保护此接口
def get_user(user_id):
    if user_id != current_user.id:
        return jsonify({'status': 'error', 'message': '无权查看他人信息'}), 403

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor() 
        
        cursor.execute("""
            SELECT id, username, phone_number, email, created_at 
            FROM users WHERE id = %s
        """, (user_id,))
        
        user_record = cursor.fetchone()
        if not user_record:
            return jsonify({'status': 'error', 'message': '用户不存在'}), 404
        
        created_at_str = user_record['created_at'].strftime('%Y-%m-%d %H:%M:%S')
        
        return jsonify({
            'status': 'success',
            'user': {
                'id': user_record['id'],
                'username': user_record['username'],
                'phoneNumber': user_record['phone_number'],
                'email': user_record['email'],
                'createdAt': created_at_str
            }
        }), 200

    except pymysql.Error as e:
        print(f"数据库错误: {e}")
        return jsonify({'status': 'error', 'message': '数据库操作失败'}), 500
    finally:
        if conn: conn.close()

#新增pow挑战获取接口
@auth_bp.route('/api/pow_challenge', methods=['GET'])
@login_required
def get_pow_challenge():
    """
    前端在每次 check_hash 之前，必须先调用这个接口获取一个随机挑战。
    """
    """
    动态难度调整版：
    根据最近 60 秒内的请求量，动态决定难度。
    """
    global REQUEST_TIMESTAMPS
    try:
        # 1. 维护时间窗口：只保留最近 60 秒的记录
        now = time.time()
        # 列表推导式：保留 (当前时间 - 记录时间) 小于 60秒 的记录
        REQUEST_TIMESTAMPS = [t for t in REQUEST_TIMESTAMPS if now - t < 60]
        
        # 2. 记录本次请求
        REQUEST_TIMESTAMPS.append(now)
        
        # 3. 计算当前负载 (QPS衡量指标)
        req_count = len(REQUEST_TIMESTAMPS)
        
        # 4. 动态设定难度策略 (你可以根据测试情况调整这些阈值)
        # 这里的阈值设得很低，是为了让手动测试时能感觉到变化
        if req_count < 5:
            difficulty = 1  # 轻松模式 (前缀0),只要 Hash 开头是 '0' (平均算 16 次)
        elif req_count < 20:  # 开头是 '00' (平均算 256 次，约 1-2 秒)
            difficulty = 2  # 正常防御 (前缀00)
        else:
            difficulty = 2  # 哪怕最高负载，也不要太高，Scrypt 256次已经很慢了
        
        # 1. 生成一个随机字符串作为挑战 (结合用户ID防止跨用户重放)
        challenge = f"{current_user.id}_{secrets.token_hex(16)}"
        # 2. 将挑战存入服务器的 session 中，稍后验证时比对
        #    Session 就像是服务端给每个用户开的一个“临时小储物柜”
        session['pow_challenge'] = challenge
        # 3. 获取配置的难度
        session['pow_difficulty'] = difficulty # 存入难度，验证时要用
        
        return jsonify({
            "status": "success",
            "challenge": challenge,
            "difficulty": difficulty,
            "load_info": f"当前负载:{req_count} (难度:{difficulty})" #以此方便前端调试看效果
        }), 200
    except Exception as e:
        return jsonify({"status": "error", "msg": f"获取挑战失败: {e}"}), 500