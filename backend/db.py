import pymysql
import pymysql.cursors
from config import DB_CONFIG # 从我们的配置中导入

def get_db_connection():
    """
    获取一个新的数据库连接
    """
    # 使用 DB_CONFIG 字典解包
    return pymysql.connect(**DB_CONFIG)