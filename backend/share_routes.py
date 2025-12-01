from flask import (
    Blueprint, request, jsonify, session, send_from_directory, current_app
)
from flask_login import login_required, current_user
import pymysql
import secrets # 用于生成随机码
import os
from db import get_db_connection
from config import UPLOAD_FOLDER # 导入你的 'files' 文件夹配置

# 1. 创建一个分享蓝图
share_bp = Blueprint('share_bp', __name__)

# ---
# API 1: 创建分享链接
# ---
@share_bp.route('/api/shares', methods=['POST'])
@login_required # 必须登录才能创建分享
def create_share_link():
    user_id = current_user.id
    data = request.get_json()
    user_file_id = data.get('user_file_id')

    # 【新增】接收前端发来的“提取码”和“分享信封”
    share_password = data.get('password') 
    key_envelope = data.get('key_envelope')

    if not all([user_file_id, share_password, key_envelope]):
        return jsonify({"status": "error", "msg": "缺少必要参数(ID/提取码/信封)"}), 400

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        # 1. 安全检查：确认这个 user_file 确实属于当前登录的用户
        cursor.execute("SELECT id FROM user_files WHERE id = %s AND user_id = %s", 
                       (user_file_id, user_id))
        if not cursor.fetchone():
            return jsonify({"status": "error", "msg": "无权分享此文件"}), 403

        # 2. 生成唯一的分享码
        share_code = secrets.token_urlsafe(8) # e.g., 'aB3xYq-8'
        
        # 3. 存入数据库 (注意：现在存的是前端传来的 password 和 key_envelope)
        sql = """
        INSERT INTO shares (share_code, user_file_id, creator_id, share_password, key_envelope)
        VALUES (%s, %s, %s, %s, %s)
        """
        cursor.execute(sql, (share_code, user_file_id, user_id, share_password, key_envelope))
        conn.commit()

        return jsonify({
            "status": "success",
            "share_code": share_code,
            "password": share_password # 返回给前端确认
        }), 201

    except Exception as e:
        if conn: conn.rollback()
        return jsonify({"status": "error", "msg": f"创建分享失败: {e}"}), 500
    finally:
        if conn: conn.close()

# ---
# API 2: 获取分享信息 (用于分享页面)
# ---
@share_bp.route('/api/shares/<share_code>', methods=['GET'])
def get_share_info(share_code):
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # 通过 share_code 连表查询文件信息，查询时带上 key_envelope
        sql = """
        SELECT 
            s.id, s.share_password,
            f.file_size,
            uf.custom_name,
            f.original_name
        FROM shares s
        JOIN user_files uf ON s.user_file_id = uf.id
        JOIN files f ON uf.file_id = f.id
        WHERE s.share_code = %s
        """
        # (这里可以添加 AND (s.expiry_time IS NULL OR s.expiry_time > NOW()) 来检查过期)
        cursor.execute(sql, (share_code,))
        share_data = cursor.fetchone() # 这是一个字典

        if not share_data:
            return jsonify({"status": "error", "msg": "分享链接不存在或已失效"}), 404

        # 决定显示的文件名
        display_name = share_data['custom_name'] or share_data['original_name']

        return jsonify({
            "status": "success",
            "file_name": display_name,
            "file_size": share_data['file_size'],
            "password_protected": (share_data['share_password'] is not None)
        }), 200

    except Exception as e:
        return jsonify({"status": "error", "msg": f"获取分享信息失败: {e}"}), 500
    finally:
        if conn: conn.close()

# ---
# API 3: 验证提取码
# ---
@share_bp.route('/api/shares/verify', methods=['POST'])
def verify_share_password():
    data = request.get_json()
    share_code = data.get('share_code')
    password = data.get('password')

    if not share_code or not password:  # 允许空字符串密码，但不允许 null
        return jsonify({"status": "error", "msg": "缺少分享码或提取码"}), 400
    
    conn = None
    try:
        data = request.get_json()
        share_code = data.get('share_code')
        password = data.get('password')
        
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT share_password, key_envelope FROM shares WHERE share_code = %s", (share_code,))
        record = cursor.fetchone()
        
        if not record: return jsonify({"status":"error", "msg":"不存在"}), 404
        
        if record['share_password'] == password:
            session[f'verified_{share_code}'] = True
            return jsonify({
                "status": "success", 
                "msg": "验证成功",
                "key_envelope": record['key_envelope'] # <--- 关键！把信封给访客
            }), 200
        else:
            return jsonify({"status":"error", "msg":"密码错误"}), 403
    except Exception as e:
        return jsonify({"status":"error", "msg":str(e)}), 500
    finally:
        if conn: conn.close()

# ---
# API 4: 下载分享的文件
# ---
@share_bp.route('/api/shares/download/<share_code>', methods=['GET'])
def download_shared_file(share_code):
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        # 1. 再次查询分享信息，这次我们需要物理路径
        sql = """
        SELECT 
            s.share_password,
            f.storage_path,
            uf.custom_name,
            f.original_name
        FROM shares s
        JOIN user_files uf ON s.user_file_id = uf.id
        JOIN files f ON uf.file_id = f.id
        WHERE s.share_code = %s
        """
        cursor.execute(sql, (share_code,))
        share_data = cursor.fetchone()

        if not share_data:
            return "分享链接不存在", 404 # 简单返回文本

        # 2. 安全检查：如果文件有密码，检查 session
        if share_data['share_password']:
            if not session.get(f'verified_{share_code}'):
                return "未验证提取码或会话已过期", 403

        # 3. 准备文件路径和名称
        storage_path = share_data['storage_path']
        physical_filename = os.path.basename(storage_path) # e.g., 'file_hash_abc...'
        download_name = share_data['custom_name'] or share_data['original_name']
        
        # 4. 发送文件
        return send_from_directory(
            UPLOAD_FOLDER,
            physical_filename,
            as_attachment=True,
            download_name=download_name
        )
        
    except Exception as e:
        print(f"下载分享文件失败: {e}")
        return "下载失败", 500
    finally:
        if conn: conn.close()

# API 5: 保存分享文件到自己的云盘
# ---
# share_routes.py -> save_shared_file 函数

@share_bp.route('/api/shares/save', methods=['POST'])
@login_required 
def save_shared_file():
    user_id = current_user.id
    
    data = request.get_json()
    share_code = data.get('share_code')
    # 【新增】接收前端转换好的新信封
    key_envelope = data.get('key_envelope') 

    if not share_code or not key_envelope:
        return jsonify({"status": "error", "msg": "缺少必要参数"}), 400

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        # 1. 验证分享有效性
        if not session.get(f'verified_{share_code}'):
            return jsonify({"status": "error", "msg": "请先验证提取码"}), 403

        # 2. 获取文件信息
        sql_get_file = """
        SELECT uf.file_id, f.original_name, uf.custom_name
        FROM shares s
        JOIN user_files uf ON s.user_file_id = uf.id
        JOIN files f ON uf.file_id = f.id
        WHERE s.share_code = %s
        """
        cursor.execute(sql_get_file, (share_code,))
        file_data = cursor.fetchone()
        
        if not file_data:
            return jsonify({"status": "error", "msg": "分享不存在"}), 404

        file_id_to_save = file_data['file_id']
        display_name = file_data['custom_name'] or file_data['original_name']

        # 3. 【核心修改】保存文件关联 + 密钥信封
        # 我们使用 INSERT IGNORE，但如果记录已存在，它不会更新信封。
        # 如果你想覆盖，可以使用 ON DUPLICATE KEY UPDATE (比较复杂)。
        # 这里假设是新保存。
        sql_save = """
        INSERT INTO user_files (user_id, file_id, custom_name, key_envelope)
        VALUES (%s, %s, %s, %s)
        ON DUPLICATE KEY UPDATE key_envelope = VALUES(key_envelope) 
        """
        # 注意：ON DUPLICATE KEY 是为了防止你之前保存过但信封坏了，可以修复
        
        cursor.execute(sql_save, (user_id, file_id_to_save, display_name, key_envelope))
        conn.commit()

        return jsonify({"status": "success", "msg": "保存成功！文件已存入您的网盘。"}), 200

    except Exception as e:
        if conn: conn.rollback()
        return jsonify({"status": "error", "msg": f"保存失败: {e}"}), 500
    finally:
        if conn: conn.close()