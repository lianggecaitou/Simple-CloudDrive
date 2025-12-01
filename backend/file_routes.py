from flask import Blueprint, request, jsonify, current_app, send_from_directory,session
from flask_login import login_required, current_user
import pymysql
import os
import hashlib # 用于计算 Hash
from db import get_db_connection # <-- 从 db.py 导入
from config import UPLOAD_FOLDER  # <-- 从 config.py 导入
import re
import shutil
import random

# 1. 创建一个文件蓝图
file_bp = Blueprint('file_bp', __name__)

# --- 文件 API (现在使用 @file_bp.route) ---

@file_bp.route('/api/check_hash', methods=['POST'])
@login_required # 保护路由，必须登录
def check_hash():
    user_id = current_user.id # 获取当前登录的用户ID

    data = request.get_json()
    file_hash = data.get('file_hash')
    file_name = data.get('file_name')
    # --- 【新增】PoW 验证逻辑 (关键部分) ---
    client_nonce = data.get('nonce')
    client_challenge = data.get('challenge')

    # 1. 检查参数
    if not all([file_hash, client_nonce is not None, client_challenge]):
        return jsonify({"status": "error", "msg": "缺少PoW参数"}), 400
    
    # 【修复代码】安全校验：必须是 64 位 Hex 字符串
    if not file_hash or not re.match(r'^[a-fA-F0-9]{64}$', file_hash):
        return jsonify({"status": "error", "msg": "非法的 Hash 格式"}), 400
    
    # 2. 检查 Session 中的挑战 (防止绕过 /api/pow_challenge 直接请求)
    server_challenge = session.get('pow_challenge')
    if not server_challenge:
        return jsonify({
            "status": "error", 
            "msg": "挑战已过期或无效，请刷新页面"
        }), 403
    
    # 3. 检查挑战匹配 (防止重放)
    if client_challenge != server_challenge:
        return jsonify({"status": "error", "msg": "挑战不匹配"}), 403
    # 4. 验证答案
    # --- 【修改点在这里】 ---
    # 旧代码: difficulty = current_app.config['POW_DIFFICULTY']
    # 新代码: 从 session 获取难度，如果没有则默认 1
    difficulty = difficulty = session.get('pow_difficulty', 1)
    try:
        # Scrypt 参数 (必须与前端一致: N=1024, r=8, p=1)
        # password = challenge (bytes)
        # salt = nonce (bytes)
        password_bytes = server_challenge.encode('utf-8')
        salt_bytes = str(client_nonce).encode('utf-8')
        
        key = hashlib.scrypt(
            password_bytes, 
            salt=salt_bytes, 
            n=1024, 
            r=8, 
            p=1, 
            dklen=32
        )
        guess_hash = key.hex()
        
        prefix = '0' * difficulty
        if not guess_hash.startswith(prefix):
            return jsonify({"status": "error", "msg": "PoW验证失败：答案错误"}), 403
            
    except Exception as e:
         print(f"Scrypt error: {e}")
         return jsonify({"status": "error", "msg": "服务端验证出错"}), 500
    
    prefix = '0' * difficulty
    if not guess_hash.startswith(prefix):
        return jsonify({"status": "error", "msg": "PoW验证失败：答案错误"}), 403
    
    # 5. 验证通过，消耗挑战
    session.pop('pow_challenge', None)

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # 步骤1：检查文件是否在 `files` 主表存在
        cursor.execute("SELECT id, original_name FROM files WHERE file_hash = %s", (file_hash,))
        file_record = cursor.fetchone() 

        if not file_record:
            # 情况C：新文件
            return jsonify({"status": "success", "exists": False}), 200
        
        # ---【核心修改：秒传不直接成功，而是发起数据挑战】---
        # 文件存在，说明有人传过。现在要验证你是不是真的也有这个文件。

        # 文件在 files 表中已存在
        file_id = file_record['id']
        original_name = file_record['original_name']
        file_size = file_record['file_size']

        # 步骤2：检查当前用户是否已在 `user_files` 表中关联此文件
        # A. 检查是不是我自己传的 (如果是自己，直接通过，不用挑战)
        cursor.execute("SELECT id FROM user_files WHERE user_id = %s AND file_id = %s", (user_id, file_id))
        if cursor.fetchone():
            return jsonify({"status": "success", "exists": True, "file_name": original_name}), 200

        # B. 发起随机抽样挑战 (Merkle Proof 的简化版：随机采样)
        # 随机挑选 4 个位置，每个位置检查 32 字节
        # 注意：Offset 必须是 16 的倍数 (AES Block Size)，方便计算 Counter
        sample_count = 4
        sample_length = 32 
        offsets = []
        
        if file_size > sample_length:
            for _ in range(sample_count):
                # 随机生成 16 的倍数的偏移量
                max_block = (file_size - sample_length) // 16
                random_block = random.randint(0, max_block)
                offsets.append(random_block * 16)
        else:
            offsets = [0] # 文件太小，直接查开头

        # C. 将正确答案（服务端计算或稍后读取）存入 Session
        # 这里我们只存题目，等用户提交时再实时读取硬盘对比，节省 Session 空间
        session['ownership_challenge'] = {
            'file_id': file_id,
            'file_hash': file_hash, # StorageID
            'offsets': offsets,
            'length': sample_length,
            'original_name': original_name # 暂存名字以便通过后返回
        }

        return jsonify({
            "status": "ownership_challenge",  # <--- 告诉前端：还没完，通过挑战再说
            "msg": "请证明你拥有该文件数据",
            "offsets": offsets,
            "length": sample_length
        }), 200
            
    except Exception as e:
        if conn: conn.rollback()
        return jsonify({"status": "error", "msg": f"查询失败: {e}"}), 500
    finally:
        if conn: conn.close()


@file_bp.route('/api/upload', methods=['POST']) # <-- 修正：你的前端在 /api/upload, 但你代码是 /upload
@login_required # 保护路由
def upload_file():
    user_id = current_user.id # 获取当前登录的用户ID

    file=request.files.get('file')
    if not file:
        return jsonify({"status": "error", "msg": "未找到 'file' 字段"}), 400
    
    # 接收元数据
    file_hash = request.form.get('file_hash')
    original_name = request.form.get('original_name')
    file_size = request.form.get('file_size')
    mime_type = request.form.get('mime_type')
    # 【新增】接收信封
    key_envelope = request.form.get('key_envelope')
    
    if not all([file_hash, original_name, file_size, mime_type]):
        return jsonify({"status": "error", "msg": "缺少必要的元信息"}), 400
    
    # 【修复代码】安全校验：必须是 64 位 Hex 字符串
    if not file_hash or not re.match(r'^[a-fA-F0-9]{64}$', file_hash):
        return jsonify({"status": "error", "msg": "非法的 Hash 格式"}), 400
    
    # 使用 UPLOAD_FOLDER 配置
    storage_path = os.path.join(UPLOAD_FOLDER, file_hash)

    if not os.path.exists(storage_path):
        try:
            file.save(storage_path)
        except Exception as e:
            return jsonify({"status": "error", "msg": f"文件保存失败: {e}"}), 500
    
    conn=None
    # 1. 路径
    temp_filename = f"temp_full_{file_hash}_{user_id}" # 区分一下分片上传的temp
    temp_path = os.path.join(UPLOAD_FOLDER, temp_filename)
    final_path = os.path.join(UPLOAD_FOLDER, file_hash)
    try:
        # 2. 先写临时文件 (原子写入准备)
        file.save(temp_path)

        # 3. 原子移动/重命名
        if os.path.exists(final_path):
            try: os.remove(temp_path)
            except: pass
        else:
            try:
                os.rename(temp_path, final_path)
            except OSError:
                # 竞争失败，说明文件已存在
                try: os.remove(temp_path)
                except: pass

        # 4. 数据库操作 (逻辑同上，直接复用数据库并发逻辑)
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # 步骤 3.1: 插入 `files` 主表
        sql_insert_file = """
        INSERT IGNORE INTO files 
            (file_hash, original_name, storage_path, file_size, mime_type, first_uploader_id)
        VALUES (%s, %s, %s, %s, %s, %s)
        """
        cursor.execute(sql_insert_file, (
            file_hash, original_name, storage_path, 
            int(file_size), mime_type, user_id
        ))
        
        # 步骤 3.2: 获取 file_id
        new_file_id = cursor.lastrowid 
        if new_file_id == 0:
            cursor.execute("SELECT id FROM files WHERE file_hash = %s", (file_hash,))
            file_record = cursor.fetchone()
            if not file_record:
                raise Exception("并发错误：文件哈希未找到")
            new_file_id = file_record['id']

        # 步骤 3.3: 插入 `user_files` 关联表
        # 【修改】插入 user_files 时带上 key_envelope
        sql_link_user = """
        INSERT IGNORE INTO user_files (user_id, file_id, custom_name, key_envelope)
        VALUES (%s, %s, %s, %s)
        """
        cursor.execute(sql_link_user, (user_id, new_file_id, original_name, key_envelope))

        # 步骤 3.4: 提交事务
        conn.commit() 

        return jsonify({
            "status": "success",
            "msg": "上传成功",
            "file_name": original_name,
            "file_hash": file_hash
        }), 200

    except Exception as e:
        if conn: conn.rollback()
        return jsonify({"status": "error", "msg": f"数据库操作失败: {e}"}), 500
    finally:
        if conn: conn.close()

@file_bp.route('/api/myfiles', methods=['GET'] )
@login_required
def get_my_files():
    user_id = current_user.id
    conn=None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        sql = """
        SELECT 
            uf.id AS user_file_id, 
            uf.custom_name,
            f.original_name,
            f.file_size,
            uf.upload_time
        FROM user_files uf
        JOIN files f ON uf.file_id = f.id
        WHERE uf.user_id = %s
        ORDER BY uf.upload_time DESC 
        """
        cursor.execute(sql, (user_id,))
        files=cursor.fetchall()

        return jsonify({"status": "success", "files": files}), 200
    except Exception as e:
        return jsonify({"status": "error", "msg": f"获取文件列表失败: {e}"}), 500
    finally:
        if conn: conn.close()

# 下载 "我的" 文件 API
@file_bp.route('/api/download/<int:user_file_id>', methods=['GET'])
@login_required
def download_my_file(user_file_id):
    user_id = current_user.id
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # --- 步骤 1: 安全检查 ---
        # 检查这个 `user_files` 记录 (uf.id = user_file_id) 是否存在
        # 并且*属于*当前登录的用户 (uf.user_id = user_id)
        sql_check = """
        SELECT f.storage_path, f.original_name, uf.custom_name 
        FROM user_files uf
        JOIN files f ON uf.file_id = f.id
        WHERE uf.id = %s AND uf.user_id = %s
        """
        cursor.execute(sql_check, (user_file_id, user_id))
        record = cursor.fetchone() # 这是一个字典

        if not record:
            # 如果 record 为 None, 意味着：
            # 1. user_file_id 不存在
            # 2. 或者这个文件不属于你
            return jsonify({"status": "error", "msg": "文件未找到或无权访问"}), 404

        # --- 步骤 2: 准备文件路径和名称 ---
        
        # 从数据库中获取物理存储路径, e.g., 'files/abcdef123...'
        storage_path = record['storage_path']
        
        # os.path.basename() 会返回 'abcdef123...' (物理文件名)
        physical_filename = os.path.basename(storage_path) 
        
        # 决定下载时显示什么文件名：
        # 优先使用用户自定义的名称，如果没有，再使用原始名称
        download_name = record['custom_name'] or record['original_name']

        # --- 步骤 3: 发送文件 ---
        # UPLOAD_FOLDER 就是你设置的 'files' 目录
        # as_attachment=True 会让浏览器弹出“另存为”对话框
        return send_from_directory(
            UPLOAD_FOLDER,  #预定义的files目录
            physical_filename,
            as_attachment=True,
            download_name=download_name # 告诉浏览器保存时的正确文件名
        )

    except Exception as e:
        print(f"下载文件失败: {e}")
        return jsonify({"status": "error", "msg": f"下载失败: {e}"}), 500
    finally:
        if conn:
            conn.close()

# file_routes.py 底部添加
#下载文件时，前端不仅需要文件内容（Blob），
#还需要那个用来解密的“钥匙信封” (key_envelope)
@file_bp.route('/api/key_envelope/<int:user_file_id>', methods=['GET'])
@login_required
def get_key_envelope(user_file_id):
    user_id = current_user.id
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # 查询该用户对该文件的密钥信封
        sql = "SELECT key_envelope FROM user_files WHERE id = %s AND user_id = %s"
        cursor.execute(sql, (user_file_id, user_id))
        record = cursor.fetchone()
        
        if not record:
            return jsonify({"status": "error", "msg": "文件不存在或无权访问"}), 404
            
        return jsonify({
            "status": "success", 
            "key_envelope": record['key_envelope']
        }), 200
    except Exception as e:
        return jsonify({"status": "error", "msg": str(e)}), 500
    finally:
        if conn: conn.close()


# --- 新增：分块上传接口 ---
# file_routes.py 中的 upload_chunk 函数

@file_bp.route('/api/upload_chunk', methods=['POST'])
@login_required
def upload_chunk():
    user_id = current_user.id
    
    # ... (参数获取部分保持不变) ...
    file = request.files.get('file')
    file_hash = request.form.get('file_hash')
    chunk_index = int(request.form.get('chunk_index'))
    total_chunks = int(request.form.get('total_chunks'))
    
    original_name = request.form.get('original_name')
    file_size = request.form.get('file_size')
    mime_type = request.form.get('mime_type')
    key_envelope = request.form.get('key_envelope')

    if not file or not file_hash:
        return jsonify({"status": "error", "msg": "参数缺失"}), 400

    # 1. 路径定义
    temp_filename = f"temp_{file_hash}_{user_id}"
    temp_path = os.path.join(UPLOAD_FOLDER, temp_filename)
    final_path = os.path.join(UPLOAD_FOLDER, file_hash)

    try:
        # 2. 追加写入 (IO操作)
        with open(temp_path, 'ab') as f:
            f.write(file.read())

        # 3. 如果是最后一片，进入“竞争高发区”
        if chunk_index == total_chunks - 1:
            
            # --- 【Fix 2: 解决文件系统并发竞争】 ---
            if os.path.exists(final_path):
                # 场景 A: 别人已经传完了 (秒传)
                try: os.remove(temp_path) # 删掉我的临时文件
                except: pass
            else:
                # 场景 B: 看起来还没传完，我来重命名
                try:
                    os.rename(temp_path, final_path)
                except OSError:
                    # 场景 C: 就在我准备重命名的 0.01秒 内，被别人抢先了！
                    # 这种情况下，也算成功（因为文件反正是有了）
                    try: os.remove(temp_path)
                    except: pass

            # --- 【Fix 2: 数据库并发处理】 ---
            conn = get_db_connection()
            cursor = conn.cursor()
            
            try:
                # 1. 尝试插入文件元数据
                # 使用 INSERT IGNORE 忽略主键/唯一键冲突
                sql_insert_file = """
                INSERT IGNORE INTO files 
                    (file_hash, original_name, storage_path, file_size, mime_type, first_uploader_id)
                VALUES (%s, %s, %s, %s, %s, %s)
                """
                cursor.execute(sql_insert_file, (
                    file_hash, original_name, final_path, 
                    int(file_size), mime_type, user_id
                ))
                
                # 2. 获取文件 ID
                file_id = cursor.lastrowid
                
                # 如果 lastrowid == 0，说明 INSERT IGNORE 触发了（文件已存在）
                # 这时我们需要查出那个已存在的 ID
                if file_id == 0:
                    cursor.execute("SELECT id FROM files WHERE file_hash = %s", (file_hash,))
                    row = cursor.fetchone()
                    if row:
                        file_id = row['id']
                    else:
                        raise Exception("数据库并发异常：插入失败且查询不到")

                # 3. 建立用户关联 (这也是并发安全的，因为有 user_id + file_id 唯一索引)
                sql_link = """
                INSERT IGNORE INTO user_files (user_id, file_id, custom_name, key_envelope)
                VALUES (%s, %s, %s, %s)
                """
                cursor.execute(sql_link, (user_id, file_id, original_name, key_envelope))
                conn.commit()

            except Exception as e:
                conn.rollback()
                raise e # 抛出给外层处理
            finally:
                conn.close()

            return jsonify({"status": "success", "msg": "上传完成"}), 200

        else:
            return jsonify({"status": "continue", "msg": f"分片 {chunk_index} 接收成功"}), 200

    except Exception as e:
        # 出错时的清理
        print(f"Upload chunk error: {e}") 
        return jsonify({"status": "error", "msg": f"系统繁忙: {str(e)}"}), 500
    
# --- 【新增】验证数据持有性接口 ---
@file_bp.route('/api/verify_ownership', methods=['POST'])
@login_required
def verify_ownership():
    user_id = current_user.id
    data = request.get_json()
    client_answers = data.get('answers') # 前端算出来的 Hash 列表
    
    # 1. 获取 Session 中的题目
    challenge_data = session.get('ownership_challenge')
    if not challenge_data or not client_answers:
        return jsonify({"status": "error", "msg": "挑战已过期或无效"}), 400

    file_id = challenge_data['file_id']
    offsets = challenge_data['offsets']
    length = challenge_data['length']
    
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # 2. 读取服务器上的真实文件
        cursor.execute("SELECT storage_path FROM files WHERE id = %s", (file_id,))
        record = cursor.fetchone()
        if not record:
             return jsonify({"status": "error", "msg": "文件原件丢失"}), 500
             
        real_path = record['storage_path']
        
        # 3. 逐个比对
        with open(real_path, 'rb') as f:
            for idx, offset in enumerate(offsets):
                f.seek(offset)
                chunk_data = f.read(length)
                
                # 计算服务端 Hash (SHA256 of Ciphertext Chunk)
                server_hash = hashlib.sha256(chunk_data).hexdigest()
                
                # 比对客户端提交的 Hash
                if client_answers[idx] != server_hash:
                    return jsonify({"status": "error", "msg": "所有权验证失败：数据不匹配"}), 403

        # 4. 验证全部通过！执行秒传逻辑 (关联数据库)
        # 注意：这里我们还需要 key_envelope，前端这次请求应该带上
        key_envelope = data.get('key_envelope')
        original_name = challenge_data['original_name']
        
        # 插入 user_files
        sql_link = """
        INSERT INTO user_files (user_id, file_id, custom_name, key_envelope) 
        VALUES (%s, %s, %s, %s)
        ON DUPLICATE KEY UPDATE upload_time=NOW()
        """
        cursor.execute(sql_link, (user_id, file_id, original_name, key_envelope))
        conn.commit()
        
        # 清除 Session
        session.pop('ownership_challenge', None)

        return jsonify({
            "status": "success", 
            "msg": "所有权验证通过，秒传成功",
            "file_name": original_name
        }), 200

    except Exception as e:
        if conn: conn.rollback()
        print(f"Verify error: {e}")
        return jsonify({"status": "error", "msg": "验证过程出错"}), 500
    finally:
        if conn: conn.close()