import os
import pymysql.cursors # (保留这个，DB_CONFIG 需要)

# --- 路径配置 (关键修改) ---

# 1. 获取 config.py 文件所在的目录的绝对路径
#    例如: "D:/.../WEB_LEARNING/backend"
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# 2. 从 'backend' 目录往上走一级, 找到项目的根目录
#    例如: "D:/.../WEB_LEARNING"
PROJECT_ROOT = os.path.dirname(BASE_DIR)

# 3. 将项目根目录和 'files' 文件夹名拼在一起
#    得到你真正想要的 "D:/.../WEB_LEARNING/files"
UPLOAD_FOLDER = os.path.join(PROJECT_ROOT, 'files')

# 4. 确保这个 *正确* 的目录存在
print(f"文件上传目录已设置为: {UPLOAD_FOLDER}") # 加上这个, 方便你调试
os.makedirs(UPLOAD_FOLDER, exist_ok=True) 

# --- Flask 和 Session 配置 (不变) ---
SECRET_KEY = 'your-very-secret-key-for-flask-login'

# --- 【新增】PoW (工作量证明) 配置 ---
# 难度：生成的 Hash 必须以此数量的 '0' 开头
# 建议值：3 (轻微延迟) 到 5 (明显延迟)
# 设为 4 意味着哈希值前4位必须是0，平均需要尝试 65536 次

# --- 数据库配置 (不变) ---
# (我们不再从 config.py 导入 DB_CONFIG, 
#  而是从 db.py 导入 get_db_connection,
#  所以这里的 'cursorclass' 字符串是给 app.config 用的)
db_config = {
    'host': 'localhost',
    'user': 'root', 
    'password': '123456789@Cyl',
    'database': 'FILE_CLOUD', 
    'charset': 'utf8mb4',
    'cursorclass': 'pymysql.cursors.DictCursor' 
}

# (这个 DB_CONFIG 字典是给 db.py 用的，保持不变)
DB_CONFIG = {
    'host': 'localhost',
    'user': 'root', 
    'password': '123456789@Cyl',
    'database': 'FILE_CLOUD', 
    'charset': 'utf8mb4',
    'cursorclass': pymysql.cursors.DictCursor 
}