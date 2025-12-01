这是一份专为后续开发者（Developer-Oriented）撰写的深度技术文档。它详细拆解了系统配置、API 接口规范、参数定义、核心安全流程以及部署指南。

-----

# 📘 SecureCloud 项目开发文档 (Technical Documentation)

**项目名称**: SecureCloud-PoW-MLE
**当前版本**: v3.0 (Refactored)
**技术栈**: 
 * **前端 (Frontend)**
    * **核心语言**: HTML5, CSS3, JavaScript (ES6+)
    * **密码学引擎**: **Web Crypto API** (原生 C++ 实现，性能极高)
        * AES-CTR (流式文件加解密)
        * AES-GCM (密钥信封保护)
        * PBKDF2 (密码派生)
    * **辅助库**:
        * Crypto-JS (仅用于分块计算 SHA-256 哈希)
        * Scrypt-JS (抗 ASIC PoW 挖矿)
        * **StreamSaver.js** (配合 ServiceWorker 实现超大文件流式下载)
    * **架构**: Web Workers (多线程处理 I/O、加密、挖矿)

 * **后端 (Backend)**
    * **框架**: Python Flask
    * **数据库**: MySQL (InnoDB 引擎)
    * **扩展库**: Flask-Login, PyMySQL
    * **安全特性**: 动态 PoW 验证, 随机密文抽样挑战 (PoDP)

-----

## ✨ 核心功能 (Key Features)

1. **🔐 现代化的端到端加密 (Modern E2EE)**
    * **流式处理**: 采用 `AES-CTR` 模式配合 `File.slice()` 和 `StreamSaver.js`，支持 GB 级大文件的上传与下载，**内存占用恒定**（仅数 MB）。
    * **收敛加密**: 密钥由文件内容哈希生成 (`Key = SHA256(Content)`)，实现“密文去重”。
    * **密钥与索引分离**: 服务器仅知晓 `StorageID (Hash(Key))`，绝不知晓文件解密密钥。

2. **🛡️ 数据持有性证明 (Proof of Data Possession, PoDP)**
    * **防御空上传**: 针对秒传接口引入交互式挑战。
    * **随机抽样**: 服务器随机指定文件的 Offset 和 Length。
    * **密文校验**: 客户端必须利用本地明文和密钥，现场计算出正确的“密文片段哈希”提交验证，**彻底阻断仅拥有 Hash 但无文件实体的攻击者**。

3. **⛏️ 动态 PoW 防御体系**
    * **Scrypt 算法**: 内存硬依赖，拉平 CPU 与 GPU 算力差距。
    * **动态难度**: 根据 QPS 实时调整难度前缀（`0` 或 `00`）。

4. **🔄 安全分享与转存**
    * **密钥重加密**: 在前端 Worker 中解开旧信封 -> 用提取码加密 -> 生成新信封。全程不解密文件实体。

-----


## 1\. 项目概述 (Overview)

本项目是一个高安全性的云存储原型系统。与传统网盘不同，它在不可信的服务器环境下实现了**端到端加密**和**重复数据删除**的共存。

**核心技术亮点**：

  * **收敛加密 (Convergent Encryption)**：基于文件内容生成密钥，实现密文去重。
  * **动态 PoW 防御 (Dynamic Proof of Work)**：引入 Scrypt 内存硬依赖算法，难度随 QPS 动态调整，防御 GPU/ASIC 滥用接口。
  * **密钥信封机制 (Key Wrapping)**：多级密钥管理，服务器仅存储加密后的密钥信封。
  * **Web Workers 多线程**：前端计算密集型任务（挖矿、加解密）完全剥离主线程。

-----

## 2\. 项目结构 (Project Structure)

```text
/project-root
├──backend
    ├── app.py              # Flask 应用入口，蓝图注册
    ├── config.py           # 配置文件 (路径, 密钥, PoW设置)
    ├── db.py               # 数据库连接池封装
    ├── extensions.py       # Flask 扩展初始化 (LoginManager)
    ├── models.py           # User 数据模型
    ├── user_routes.py      # 用户认证路由 (注册/登录/PoW挑战)
    ├── file_routes.py      # 文件路由 (上传/下载/秒传/信封获取)
    ├── share_routes.py     # 分享路由 (创建/验证/保存分享)
|
├── files/              # [自动生成] 物理文件存储目录
│
├──fronter
    ├── index.html          # 登录页面 (含自动跳转逻辑)
    ├── register.html       # 注册页面
    ├── home.html           # 主页 (文件列表, 上传, 分享, 个人下载)
    ├── share.html          # 分享下载页 (提取码验证, 转存到云盘)
    └── worker.js           # [核心] 前端多线程处理 (PoW, AES加解密, 密钥转码)
```

-----

## 3\. 基本配置 (Configuration)

配置文件位于 `config.py`。

| 变量名 | 默认值/逻辑 | 说明 |
| :--- | :--- | :--- |
| `BASE_DIR` | `os.path.abspath(__file__)` | 当前文件所在目录 |
| `UPLOAD_FOLDER` | `../files` | **重要**：物理文件存储路径，系统会自动创建 |
| `SECRET_KEY` | string | Flask Session 加密密钥，生产环境请修改 |
| `DB_CONFIG` | Dictionary | MySQL 连接配置 (host, user, password, database) |
| `POW_DIFFICULTY`| 动态 | 初始基准难度，实际难度由 `user_routes.py` 动态控制 |

**注意**：`user_routes.py` 中包含全局变量 `REQUEST_TIMESTAMPS` 用于计算 QPS 并动态调整 PoW 难度。

-----

## 4\. 数据库设计 (Database Schema)

系统包含四张核心表：

1.  **`users`**: 存储用户凭证。
2.  **`files`**: **去重核心表**。存储文件的物理信息（`file_hash`, `storage_path`）。注意：这里的 `file_hash` 是**原始文件**的 SHA-256。
3.  **`user_files`**: **权限核心表**。连接 User 和 File。
      * 关键字段 `key_envelope`: 存储用**用户登录密码**加密后的文件密钥。
4.  **`shares`**: **分享核心表**。
      * 关键字段 `share_password`: 提取码（明文存储，用于校验）。
      * 关键字段 `key_envelope`: 存储用**提取码**加密后的文件密钥。
在 MySQL 中创建一个名为 FILE_CLOUD 的数据库，并执行以下 SQL 语句建立表结构：

```SQL
        -- 用户表
        CREATE TABLE users (
            id INT AUTO_INCREMENT PRIMARY KEY,
            username VARCHAR(50) UNIQUE NOT NULL,
            password_hash VARCHAR(255) NOT NULL,
            phone_number VARCHAR(20),
            email VARCHAR(100),
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        -- 文件元数据表 (存储密文信息)
        CREATE TABLE files (
            id BIGINT AUTO_INCREMENT PRIMARY KEY,
            file_hash VARCHAR(64) UNIQUE NOT NULL COMMENT '原始文件的SHA256 (也是去重指纹)',
            original_name VARCHAR(255) NOT NULL,
            storage_path VARCHAR(1024) NOT NULL,
            file_size BIGINT NOT NULL,
            mime_type VARCHAR(100),
            upload_time DATETIME DEFAULT CURRENT_TIMESTAMP,
            first_uploader_id INT,
            INDEX idx_file_hash (file_hash)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

        -- 用户-文件关联表 (存储密钥信封)
        CREATE TABLE user_files (
            id BIGINT AUTO_INCREMENT PRIMARY KEY,
            user_id INT NOT NULL,
            file_id BIGINT NOT NULL,
            upload_time DATETIME DEFAULT CURRENT_TIMESTAMP,
            custom_name VARCHAR(255),
            key_envelope VARCHAR(1024) COMMENT '用登录密码加密的文件密钥',
            UNIQUE KEY uk_user_file (user_id, file_id),
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY (file_id) REFERENCES files(id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

        -- 分享表
        CREATE TABLE shares (
            id BIGINT AUTO_INCREMENT PRIMARY KEY,
            share_code VARCHAR(16) NOT NULL UNIQUE,
            user_file_id BIGINT NOT NULL,
            creator_id INT NOT NULL,
            share_password VARCHAR(10) COMMENT '提取码',
            key_envelope VARCHAR(1024) COMMENT '用提取码加密的文件密钥',
            created_time DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_file_id) REFERENCES user_files(id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
```
-----
## 5. API 接口文档 (API Reference)

所有需要登录的接口均需在请求头携带 Session Cookie。前端请求时需配置 `credentials: 'include'`。

### 5.1 认证模块 (user_routes.py)

#### `POST /api/register`
* **功能**: 注册新用户。
* **参数 (JSON)**:
    * `username`: 用户名
    * `password`: 密码 (明文，后端会进行 PBKDF2 哈希)
    * `phoneNumber`: 手机号
    * `email`: 邮箱
* **响应**: `201 Created` - `{"status": "success", "userId": 1, ...}`

#### `POST /api/login`
* **功能**: 用户登录，建立会话。
* **参数 (JSON)**:
    * `username`: 用户名
    * `password`: 密码
* **响应**: `200 OK` - `{"status": "success", "user": {...}}`

#### `POST /api/logout`
* **功能**: 登出，清除服务器端 Session。
* **响应**: `200 OK`

#### `GET /api/user/<int:user_id>`
* **功能**: 获取用户信息。
* **权限**: 仅限查询当前登录用户自己。

#### `GET /api/pow_challenge`
* **功能**: 获取上传/秒传前必须的 PoW 挑战题目。
* **逻辑**: 基于最近 60 秒的 QPS 动态调整难度。
* **响应**:
    * `challenge`: (String) 随机挑战字符串
    * `difficulty`: (Int) 难度系数 (前缀 0 的个数)
    * `load_info`: (String) 当前负载信息

---

### 5.2 文件模块 (file_routes.py)

#### `POST /api/check_hash` (秒传检测 & PoDP 触发)
* **功能**: 检查文件是否已存在，并进行所有权挑战。
* **参数 (JSON)**:
    * `file_name`: 原始文件名
    * `file_hash`: **StorageID** (即 `SHA256(FileKey)`, 不是文件内容的 Hash)
    * `challenge`: 对应的 PoW 题目
    * `nonce`: 前端算出的 PoW 答案
* **响应情况**:
    1.  **文件不存在**: `{"status": "success", "exists": False}` (前端需走上传流程)
    2.  **秒传命中 (属于自己)**: `{"status": "success", "exists": True, "file_name": "..."}`
    3.  **触发所有权验证 (PoDP)**:
        * `status`: `"ownership_challenge"`
        * `msg`: `"请证明你拥有该文件数据"`
        * `offsets`: `[10240, 50000, ...]` (需要验证的字节偏移量数组)
        * `length`: `32` (每个采样点的长度)

#### `POST /api/verify_ownership` (PoDP 验证提交)
* **功能**: 提交所有权挑战的答案，完成秒传。
* **参数 (JSON)**:
    * `answers`: `["hash1", "hash2", ...]` (对应偏移量处**密文**的 SHA-256 列表)
    * `key_envelope`: (String) 用用户密码加密的文件密钥信封
* **响应**: `{"status": "success", "msg": "所有权验证通过，秒传成功"}`

#### `POST /api/upload_chunk` (分片上传)
* **功能**: 上传文件的加密分片 (流式)。
* **Content-Type**: `multipart/form-data`
* **参数**:
    * `file`: (Binary) 加密后的分片数据 Blob
    * `file_hash`: **StorageID** (用于标识文件)
    * `chunk_index`: (Int) 当前分片序号 (0 开始)
    * `total_chunks`: (Int) 总分片数
    * `original_name`: 原始文件名 (仅最后一片需传)
    * `file_size`: 原始大小 (仅最后一片需传)
    * `mime_type`: 文件类型 (仅最后一片需传)
    * `key_envelope`: 密钥信封 (仅最后一片需传)
* **逻辑**: 写入临时文件 -> (最后一片) 原子重命名 & 写入数据库。

#### `GET /api/myfiles`
* **功能**: 获取当前用户的文件列表。
* **响应**: `{"files": [{ "user_file_id": 1, "custom_name": "a.txt", "file_size": 1024, ... }]}`

#### `GET /api/download/<int:user_file_id>`
* **功能**: 下载物理文件（密文流）。
* **Headers**: 支持 `Range: bytes=start-end` 请求头。
* **响应**: 二进制流 (application/octet-stream)。

#### `GET /api/key_envelope/<int:user_file_id>`
* **功能**: 获取解密所需的密钥信封。
* **响应**: `{"status": "success", "key_envelope": "Base64String..."}`

---

### 5.3 分享模块 (share_routes.py)

#### `POST /api/shares` (创建分享)
* **功能**: 生成分享链接。
* **参数 (JSON)**:
    * `user_file_id`: 文件的 ID
    * `password`: 前端生成的提取码 (明文)
    * `key_envelope`: 用**提取码**加密后的新信封
* **响应**: `{"share_code": "AbCd-123", ...}`

#### `GET /api/shares/<share_code>`
* **功能**: 获取分享页面的基本信息。
* **响应**: `{"file_name": "...", "file_size": 1024, "password_protected": true}`

#### `POST /api/shares/verify` (验证提取码)
* **功能**: 验证访客输入的提取码。
* **参数 (JSON)**: `share_code`, `password`
* **响应**: `{"status": "success", "key_envelope": "..."}` (返回信封供前端解密)

#### `GET /api/shares/download/<share_code>`
* **功能**: 下载分享的文件（密文流）。
* **前置条件**: 需先调用 `verify` 接口通过 Session 验证。

#### `POST /api/shares/save` (转存到网盘)
* **功能**: 将分享文件保存到当前登录用户的网盘。
* **参数 (JSON)**:
    * `share_code`: 分享码
    * `key_envelope`: **新信封** (用**当前登录用户密码**重新加密后的)
* **响应**: `{"status": "success", "msg": "保存成功"}`

---

## 6. 前端 Worker 机制说明 (Frontend Guide)

为了性能和流畅度，所有计算密集型任务均在 `worker.js` 中执行，主线程通过 `runWorkerTask` 封装调用。

### 核心任务类型 (`data.type`)

1.  **`pow`** (工作量证明)
    * **输入**: `challenge` (字符串), `difficulty` (整数)
    * **算法**: **Scrypt** (内存硬依赖算法，防止 ASIC 加速)
    * **输出**: `nonce` (整数, 满足哈希前缀条件的随机数)

2.  **`encrypt_chunk`** (流式上传加密)
    * **输入**: `chunkBuffer` (明文分片), `fileHash` (AES Key), `chunkIndex` (分片序号)
    * **算法**: **AES-CTR**
    * **逻辑**: 根据 `chunkIndex` 和 `CHUNK_SIZE` 计算精确的 `Counter` 偏移量，确保流式加密结果与全量加密一致。
    * **输出**: `encryptedBuffer` (密文分片)

3.  **`encrypt_range`** (PoDP 所有权验证)
    * **输入**: `chunkBuffer` (随机读取的明文), `fileHash` (AES Key), `offset` (字节偏移量)
    * **算法**: **AES-CTR**
    * **逻辑**: 根据 `offset` 计算对应的 `Counter`，加密该片段以匹配服务器端的密文。
    * **输出**: `encryptedBuffer` (用于计算 Hash 提交给服务器)

4.  **`generate_envelope`** (生成信封)
    * **输入**: `fileHash` (被保护的密钥), `userPassword` (保护锁)
    * **算法**: **AES-GCM** (带完整性校验) + **PBKDF2** (密码派生)
    * **输出**: `envelope` (Base64 编码的 `IV + Ciphertext`)

5.  **`decrypt_chunk`** (流式下载解密)
    * **输入**: `chunkBuffer` (密文分片), `fileHash` (AES Key), `chunkIndex`
    * **算法**: **AES-CTR**
    * **输出**: `decryptedBuffer` (明文分片, 喂给 StreamSaver)

6.  **`unwrap_envelope`** (解开信封)
    * **输入**: `envelope` (Base64), `password` (用户密码 或 提取码)
    * **算法**: **AES-GCM** 解密
    * **输出**: `fileHash` (原始文件密钥)

7.  **`re_encrypt`** (创建分享 - 换锁)
    * **输入**: `userEnvelope` (旧信封), `userPassword`, `sharePassword` (新密码)
    * **逻辑**: 解开旧信封 -> 拿到 Key -> 用 `sharePassword` 加密 -> 生成新信封。
    * **输出**: `shareEnvelope`

8.  **`transcode_key`** (保存分享 - 换锁)
    * **输入**: `shareEnvelope` (分享信封), `sharePassword`, `userPassword` (新主人的密码)
    * **逻辑**: 解开分享信封 -> 拿到 Key -> 用 `userPassword` 加密 -> 生成新信封。
    * **输出**: `userEnvelope`
-----

## 7\. 项目启动指南 (Installation & Startup)

### 环境要求

  * Python 3.11+
  * MySQL 8.0+

### 步骤 1: 数据库初始化

在 MySQL 中创建数据库 `FILE_CLOUD`，并执行本文档第 4 节或 README 中的 SQL 语句创建表。

### 步骤 2: 后端依赖安装

```bash
pip install flask flask-cors flask-login pymysql
```

### 步骤 3: 启动后端

```bash
# 确保在项目根目录
python app.py
```

终端应显示 `Running on http://0.0.0.0:5000`。

### 步骤 4: 前端访问

**重要**：由于使用了 Web Workers，浏览器出于安全策略，无法通过 `file://` 协议加载 `worker.js`。你必须通过 HTTP 服务访问前端。

**方法 A (VS Code)**:
安装 "Live Server" 插件，右键 `index.html` -\> "Open with Live Server"。

**方法 B (Python SimpleHTTPServer)**:
在项目根目录新开一个终端：

```bash
python -m http.server 8000
```

然后访问 `http://localhost:8000/index.html`。

-----

## 8\. 常见问题排查 (Troubleshooting)

1.  **保存分享时提示 "提取码校验错误"**:
      * 原因：数据库 `shares` 表的 `key_envelope` 字段长度不够（默认为 VARCHAR 255 可能不足）。
      * 解决：`ALTER TABLE shares MODIFY COLUMN key_envelope VARCHAR(1024);` 并重新生成分享。
2.  **Web Worker 报错或不更新**:
      * 原因：浏览器缓存了旧的 `worker.js`。
      * 解决：开发时请开启浏览器开发者工具的 "Disable cache"，或使用 `Shift+F5` 强制刷新。
3.  **下载后文件乱码**:
      * 原因：Worker 中解密时未将 Base64 字符串正确还原。
      * 检查：确保 `worker.js` 的 `decrypt` 分支使用了 `new TextDecoder().decode(encryptedBlob)` 将 Blob 转回字符串后再传入 CryptoJS。