// worker.js - 重构版

importScripts('https://cdnjs.cloudflare.com/ajax/libs/scrypt-js/3.0.1/scrypt.min.js');
// 注意：我们移除了 CryptoJS 的依赖，除了 scrypt，其他都用原生 API

// 辅助：Hex 转 Uint8Array
function hexToBytes(hex) {
    return new Uint8Array(hex.match(/.{1,2}/g).map(byte => parseInt(byte, 16)));
}

// 辅助：Uint8Array 转 Hex
function bytesToHex(bytes) {
    return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

// 辅助：导入密钥 (Raw -> CryptoKey)
//是 Web Crypto API 的核心用法之一，作用是把「原始二进制密钥」转换成浏览器 
// JS 环境能识别的「加密对象密钥（CryptoKey）」，专门用于 AES-CTR 模式的加密 / 解密
async function importSecretKey(rawKeyBytes) {
    return await crypto.subtle.importKey(
        "raw",          // 第1个参数：输入密钥的格式
        rawKeyBytes,    // 第2个参数：原始密钥的二进制数据
        { name: "AES-CTR" },  // 第3个参数：密钥要用于的算法配置
        false,          // 第4个参数：是否允许密钥被再次导出（安全控制）
        ["encrypt", "decrypt"]  // 第5个参数：密钥的用途（能做什么操作）
    );
}

// 辅助：导入用户密码包装密钥 (PBKDF2 或 直接 Hash)
async function importPasswordKey(password) {
    const enc = new TextEncoder();
    const keyMaterial = await crypto.subtle.importKey(
        "raw", enc.encode(password), "PBKDF2", false, ["deriveKey"]
    );
    // 简单起见，用 SHA-256 把密码变成 256位 AES 密钥
    return await crypto.subtle.deriveKey(
        { name: "PBKDF2", salt: new Uint8Array(16), iterations: 1000, hash: "SHA-256" },
        keyMaterial, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]
    );
}


onmessage = async function(e) {
    const data = e.data;

    try {
        // --- 任务 A: PoW 挖矿 (保持不变) ---
        if (data.type === 'pow') {
            const { challenge, difficulty } = data;
            const N = 1024, r = 8, p = 1, dkLen = 32;
            const prefix = '0'.repeat(difficulty);
            const password = new TextEncoder().encode(challenge);
            let nonce = 0;
            
            // 简单的防死循环限制
            const maxNonce = 1000000; 

            while (nonce < maxNonce) {
                const salt = new TextEncoder().encode(String(nonce));
                const resultBytes = await scrypt.scrypt(password, salt, N, r, p, dkLen);
                const resultHex = bytesToHex(resultBytes);
                if (resultHex.startsWith(prefix)) {
                    postMessage({ type: 'success', mode: 'pow', nonce: nonce });
                    return;
                }
                nonce++;
                if(nonce % 5000 === 0) postMessage({ type: 'progress', msg: `挖矿中...${nonce}` });
            }
            throw new Error("挖矿超时，请重试");
        }

        // --- 任务 B: 分片加密 (Chunk Encrypt) ---
        // 这是 Fix 1 的核心。我们要加密一个 2MB 的切片。
        // 为了支持流式解密，我们使用 AES-CTR (计数器模式)，它不需要填充，适合并行/流式。
        else if (data.type === 'encrypt_chunk') {
            const { chunkBuffer, fileHash, chunkIndex, chunkSize } = data;

            // 1. 准备密钥：直接用 fileHash (32字节) 作为密钥
            const keyBytes = hexToBytes(fileHash); // SHA256 正好 32 bytes
            const key = await importSecretKey(keyBytes);

            // 2. 准备计数器 (Counter)
            // AES-CTR 需要一个 16字节的 Counter Block。
            // 我们用 fileHash 的前 16 字节作为初始 IV (Nonce)。
            const iv = keyBytes.slice(0, 16);
            
            // 【关键】：计算当前分片的 Counter 偏移量
            // AES 块大小是 16 字节。
            // 当前分片之前的总字节数 = chunkIndex * chunkSize
            // Counter 必须增加 (chunkIndex * chunkSize) / 16
            // 这是一个大数加法，WebCrypto 的 AES-CTR 会自动处理，只要我们告诉它 counter 即可。
            // 但 WebCrypto 的 CTR 实现需要我们在 IV 里手动加？
            // 不，标准 AES-CTR 的 counter 是 IV 后半部分递增。
            // 为了简单，我们每次只加密一个 Block，使用 AES-CTR 的特性：
            // "counter" 参数指定初始计数器块。
            
            // *简单做法*：如果为了绝对的流式安全，计算 Counter 有点复杂。
            // 我们换个思路：每个 Chunk 独立加密？不行，那样解密很麻烦。
            
            // *修正做法*：使用 AES-CTR，并正确计算 Counter。
            // 128 bit Counter = 16 bytes.
            // 我们把 IV 当作一个大整数，加上 (chunkIndex * chunkSize / 16)。
            // 由于 JS BigInt 处理这个很方便。
            
            const initialCounter = BigInt('0x' + bytesToHex(iv));
            const blockOffset = BigInt((chunkIndex * chunkSize) / 16); 
            const currentCounter = initialCounter + blockOffset;
            
            // 转回 16字节 Buffer
            let currentCounterHex = currentCounter.toString(16).padStart(32, '0');
            // 截取后32位（如果有进位导致变长，虽然 hash 碰撞概率极低）
            if(currentCounterHex.length > 32) currentCounterHex = currentCounterHex.slice(-32);
            
            const currentIv = hexToBytes(currentCounterHex);

            // 3. 执行加密
            const encryptedBuffer = await crypto.subtle.encrypt(
                {
                    name: "AES-CTR",
                    counter: currentIv, // 当前分片的起始计数器
                    length: 64          // Counter 的长度 (bits)，通常 64 或 128
                },
                key,
                chunkBuffer
            );

            postMessage({
                type: 'success',
                mode: 'encrypt_chunk',
                encryptedBuffer: encryptedBuffer,
                chunkIndex: chunkIndex
            }, [encryptedBuffer]); // Transferable Object 零拷贝
        }

        // --- 任务 C: 生成信封 (Generate Envelope) ---
        else if (data.type === 'generate_envelope') {
            const { fileHash, userPassword } = data;
            // 1. 密钥 = FileHash (Hex string -> Bytes)
            const fileKeyBytes = new TextEncoder().encode(fileHash); // 这里存 Hash 字符串即可
            // 2. 锁 = UserPassword
            const wrappingKey = await importPasswordKey(userPassword);
            const iv = crypto.getRandomValues(new Uint8Array(12)); // GCM 推荐 12 bytes IV
            // 3. 加密
            const encryptedKey = await crypto.subtle.encrypt(
                { name: "AES-GCM", iv: iv },
                wrappingKey,
                fileKeyBytes
            );
            // 4. 打包信封 (IV + 密文) -> Base64
            // 简单拼接：IV(12) + Ciphertext
            const envelopeBuffer = new Uint8Array(iv.length + encryptedKey.byteLength);
            envelopeBuffer.set(iv, 0);
            envelopeBuffer.set(new Uint8Array(encryptedKey), 12);
            
            // Buffer 转 Base64
            const base64Envelope = btoa(String.fromCharCode(...envelopeBuffer));

            postMessage({ type: 'success', mode: 'generate_envelope', envelope: base64Envelope });
        }

        // --- 任务 D: 文件解密 (Decrypt Stream/Chunk) ---
        // 逻辑与加密(encrypt_chunk)几乎一致，因为 AES-CTR 是对称的
        else if (data.type === 'decrypt_chunk') {
            const { chunkBuffer, fileHash, chunkIndex, chunkSize } = data;

            try {
                // 1. 恢复密钥 (Hash -> Key)
                const keyBytes = hexToBytes(fileHash);
                const key = await importSecretKey(keyBytes);

                // 2. 恢复计数器 (Counter)
                // 必须与加密时完全一致：IV = Hash的前16字节
                const iv = keyBytes.slice(0, 16);
                const initialCounter = BigInt('0x' + bytesToHex(iv));
                const blockOffset = BigInt((chunkIndex * chunkSize) / 16);
                const currentCounter = initialCounter + blockOffset;
                
                let currentCounterHex = currentCounter.toString(16).padStart(32, '0');
                if(currentCounterHex.length > 32) currentCounterHex = currentCounterHex.slice(-32);
                const currentIv = hexToBytes(currentCounterHex);

                // 3. 执行解密 (CTR 模式下，解密 = 加密)
                const decryptedBuffer = await crypto.subtle.decrypt( // 或 encrypt，结果一样
                    {
                        name: "AES-CTR",
                        counter: currentIv,
                        length: 64
                    },
                    key,
                    chunkBuffer
                );

                postMessage({
                    type: 'success',
                    mode: 'decrypt_chunk',
                    decryptedBuffer: decryptedBuffer,
                    chunkIndex: chunkIndex
                }, [decryptedBuffer]);

            } catch (e) {
                postMessage({ type: 'error', msg: "解密失败: " + e.message });
            }
        }

        // --- 任务 E: 解析信封 (Unwrap Envelope) ---
        // 辅助任务：用密码解开信封，拿到 fileHash
        else if (data.type === 'unwrap_envelope') {
            const { envelope, password } = data; // envelope 是 Base64
            try {
                // 1. Base64 -> Uint8Array
                const rawEnvelope = Uint8Array.from(atob(envelope), c => c.charCodeAt(0));
                
                // 2. 提取 IV (前12字节) 和 密文
                const iv = rawEnvelope.slice(0, 12);
                const ciphertext = rawEnvelope.slice(12);

                // 3. 准备解密密钥
                const wrappingKey = await importPasswordKey(password);

                // 4. 解密
                const decryptedBuffer = await crypto.subtle.decrypt(
                    { name: "AES-GCM", iv: iv },
                    wrappingKey,
                    ciphertext
                );
                
                // 5. 转回字符串 (得到 fileHash)
                const fileHash = new TextDecoder().decode(decryptedBuffer);
                
                postMessage({ type: 'success', mode: 'unwrap_envelope', fileHash: fileHash });

            } catch (e) {
                postMessage({ type: 'error', msg: "密码错误或信封损坏" });
            }
        }

        // --- 任务 F: 分享授权 (Re-Encrypt: User -> Share) ---
        else if (data.type === 're_encrypt') {
            const { userEnvelope, userPassword, sharePassword } = data;
            try {
                // 1. 解开旧信封 (User)
                // ... (逻辑同 unwrap_envelope) ...
                const rawUserEnv = Uint8Array.from(atob(userEnvelope), c => c.charCodeAt(0));
                const uIv = rawUserEnv.slice(0, 12);
                const uCipher = rawUserEnv.slice(12);
                const uKey = await importPasswordKey(userPassword);
                
                const fileHashBuffer = await crypto.subtle.decrypt(
                    { name: "AES-GCM", iv: uIv },
                    uKey,
                    uCipher
                );
                // 注意：这里保持 Buffer 状态，不需要转 String 再转回来
                
                // 2. 验证 Hash 格式 (简单验证长度 32 bytes * 2 = 64 chars? No, fileHash is stored as string bytes)
                // 之前存的是 hex string (64 bytes), 所以解出来应该是 64 bytes.

                // 3. 创建新信封 (Share)
                const sKey = await importPasswordKey(sharePassword);
                const sIv = crypto.getRandomValues(new Uint8Array(12));
                
                const sEncrypted = await crypto.subtle.encrypt(
                    { name: "AES-GCM", iv: sIv },
                    sKey,
                    fileHashBuffer // 直接加密 fileHash 的 buffer
                );

                // 4. 打包
                const sEnvBuf = new Uint8Array(sIv.length + sEncrypted.byteLength);
                sEnvBuf.set(sIv, 0);
                sEnvBuf.set(new Uint8Array(sEncrypted), 12);
                const shareEnvelope = btoa(String.fromCharCode(...sEnvBuf));

                postMessage({ type: 'success', mode: 're_encrypt', shareEnvelope: shareEnvelope });

            } catch (e) {
                postMessage({ type: 'error', msg: "授权失败: " + e.message });
            }
        }

        // --- 任务 G: 转存密钥 (Transcode: Share -> User) ---
        else if (data.type === 'transcode_key') {
            const { shareEnvelope, sharePassword, userPassword } = data;
            try {
                // 1. 解开分享信封
                const rawShareEnv = Uint8Array.from(atob(shareEnvelope), c => c.charCodeAt(0));
                const sIv = rawShareEnv.slice(0, 12);
                const sCipher = rawShareEnv.slice(12);
                const sKey = await importPasswordKey(sharePassword);

                const fileHashBuffer = await crypto.subtle.decrypt(
                    { name: "AES-GCM", iv: sIv },
                    sKey,
                    sCipher
                );

                // 2. 用用户密码重新加密
                const uKey = await importPasswordKey(userPassword);
                const uIv = crypto.getRandomValues(new Uint8Array(12));
                
                const uEncrypted = await crypto.subtle.encrypt(
                    { name: "AES-GCM", iv: uIv },
                    uKey,
                    fileHashBuffer
                );

                // 3. 打包
                const uEnvBuf = new Uint8Array(uIv.length + uEncrypted.byteLength);
                uEnvBuf.set(uIv, 0);
                uEnvBuf.set(new Uint8Array(uEncrypted), 12);
                const userEnvelope = btoa(String.fromCharCode(...uEnvBuf));

                postMessage({ type: 'success', mode: 'transcode_key', userEnvelope: userEnvelope });

            } catch (e) {
                postMessage({ type: 'error', msg: "转存失败: " + e.message });
            }
        }
        // --- 【新增】任务 H: 范围加密 (用于所有权证明) ---
        else if (data.type === 'encrypt_range') {
            const { chunkBuffer, fileHash, offset } = data;
            
            // 1. 准备密钥
            const keyBytes = hexToBytes(fileHash);
            const key = await importSecretKey(keyBytes);

            // 2. 计算精准的 Counter
            // 必须与上传时完全一致：Offset 必须是 16 的倍数
            const iv = keyBytes.slice(0, 16);
            const initialCounter = BigInt('0x' + bytesToHex(iv));
            const blockOffset = BigInt(offset) / 16n; // 直接用字节偏移量除以 16
            const currentCounter = initialCounter + blockOffset;
            
            let currentCounterHex = currentCounter.toString(16).padStart(32, '0');
            if(currentCounterHex.length > 32) currentCounterHex = currentCounterHex.slice(-32);
            const currentIv = hexToBytes(currentCounterHex);

            // 3. 加密这段小数据
            const encryptedBuffer = await crypto.subtle.encrypt(
                { name: "AES-CTR", counter: currentIv, length: 64 },
                key,
                chunkBuffer
            );

            postMessage({
                type: 'success',
                mode: 'encrypt_range',
                encryptedBuffer: encryptedBuffer
            }, [encryptedBuffer]);
        }
    } catch (e) {
        postMessage({ type: 'error', msg: e.message });
    }
};