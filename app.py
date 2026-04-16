from flask import Flask, render_template, request, jsonify
import numpy as np
import os
import tempfile
from PIL import Image
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
import jpeg_toolbox as jt

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 100 * 1024 * 1024  # ← Dòng này là quan trọng nhất

def get_key(key_str):
    return key_str.encode('utf-8').ljust(16)[:16]

@app.route('/')
def home():
    return render_template('home.html')

@app.route('/encrypt-page')
def encrypt_page():
    return render_template('encrypt.html')

@app.route('/decrypt-page')
def decrypt_page():
    return render_template('decrypt.html')

# ====================== MÃ HÓA (GIỮ NGUYÊN) ======================
@app.route('/encrypt', methods=['POST'])
def encrypt():
    file = request.files.get('file')
    key_str = request.form.get('key', '').strip()

    if not file:
        return jsonify({"status": "error", "error": "Vui lòng chọn file ảnh JPEG"}), 400
    if len(key_str) < 8:
        return jsonify({"status": "error", "error": "Khóa bí mật phải có ít nhất 8 ký tự"}), 400

    try:
        img = Image.open(file.stream).convert('RGB')
        w, h = img.size
        new_w = ((w + 7) // 8) * 8
        new_h = ((h + 7) // 8) * 8
        if w != new_w or h != new_h:
            img = img.resize((new_w, new_h), Image.LANCZOS)
            print(f"Resize: {w}x{h} → {new_w}x{new_h}")

        with tempfile.NamedTemporaryFile(suffix='.jpg', delete=False) as tmp:
            img.save(tmp.name, format='JPEG', quality=95, subsampling=0)
            tmp_path = tmp.name

        jpeg_dict = jt.load(tmp_path)
        coef_arrays = jpeg_dict['coef_arrays']
        iv = os.urandom(16)
        key = get_key(key_str)

        cipher = Cipher(algorithms.AES128(key), modes.CTR(iv), backend=default_backend())
        encryptor = cipher.encryptor()

        dc_values = []
        positions = []

        for comp in range(len(coef_arrays)):
            arr = np.asarray(coef_arrays[comp])
            shape = arr.shape
            print(f"Component {comp} shape: {shape}")

            if len(shape) == 2:
                h, w = shape
                for i in range(h):
                    for j in range(w):
                        dc_values.append(int(arr[i, j]))
                        positions.append((comp, i, j))
            elif len(shape) == 4:
                h, w = shape[0], shape[1]
                for i in range(h):
                    for j in range(w):
                        dc_values.append(int(arr[i, j, 0, 0]))
                        positions.append((comp, i, j))
            else:
                print(f"⚠️ Bỏ qua component {comp}")
                continue

        dc_bytes = np.array(dc_values, dtype=np.int16).tobytes()
        encrypted_bytes = encryptor.update(dc_bytes) + encryptor.finalize()
        encrypted_dc = np.frombuffer(encrypted_bytes, dtype=np.int16)

        encrypted_dc = np.clip(encrypted_dc, -1000, 1000)

        idx = 0
        for comp, i, j in positions:
            arr = coef_arrays[comp]
            if len(arr.shape) == 2:
                arr[i, j] = int(encrypted_dc[idx])
            elif len(arr.shape) == 4:
                arr[i, j, 0, 0] = int(encrypted_dc[idx])
            idx += 1

        jpeg_dict['coef_arrays'] = coef_arrays

        tmp_out = tmp_path + "_enc.jpg"
        jt.save(jpeg_dict, tmp_out)

        with open(tmp_out, 'rb') as f:
            result = f.read()

        os.unlink(tmp_path)
        os.unlink(tmp_out)

        return jsonify({
            "status": "success",
            "encrypted_image": result.hex(),
            "iv": iv.hex()
        })

    except Exception as e:
        import traceback
        traceback.print_exc()
        return jsonify({"status": "error", "error": f"Lỗi mã hóa: {str(e)}"}), 500


# ====================== GIẢI MÃ ======================
@app.route('/decrypt', methods=['POST'])
def decrypt():
    encrypted_hex = request.form.get('encrypted_image')
    key_str = request.form.get('key', '').strip()
    iv_hex = request.form.get('iv')

    if not all([encrypted_hex, key_str, iv_hex]):
        return jsonify({"status": "error", "error": "Thiếu dữ liệu (ảnh, khóa hoặc IV)"}), 400
    if len(key_str) < 8:
        return jsonify({"status": "error", "error": "Khóa phải có ít nhất 8 ký tự"}), 400

    try:
        encrypted_bytes = bytes.fromhex(encrypted_hex)
        iv = bytes.fromhex(iv_hex)
        key = get_key(key_str)

        cipher = Cipher(algorithms.AES128(key), modes.CTR(iv), backend=default_backend())
        decryptor = cipher.decryptor()
        decrypted_dc_bytes = decryptor.update(encrypted_bytes) + decryptor.finalize()
        decrypted_dc = np.frombuffer(decrypted_dc_bytes, dtype=np.int16)

        with tempfile.NamedTemporaryFile(suffix='.jpg', delete=False) as tmp:
            tmp.write(encrypted_bytes)
            tmp_path = tmp.name

        jpeg_dict = jt.load(tmp_path)
        coef_arrays = jpeg_dict['coef_arrays']

        positions = []
        for comp in range(len(coef_arrays)):
            arr = np.asarray(coef_arrays[comp])
            shape = arr.shape
            print(f"Decrypt - Component {comp} shape: {shape}")

            if len(shape) == 2:
                h, w = shape
                for i in range(h):
                    for j in range(w):
                        positions.append((comp, i, j))
            elif len(shape) == 4:
                h, w = shape[0], shape[1]
                for i in range(h):
                    for j in range(w):
                        positions.append((comp, i, j))

        idx = 0
        for comp, i, j in positions:
            arr = coef_arrays[comp]
            if len(arr.shape) == 2:
                arr[i, j] = int(decrypted_dc[idx])
            elif len(arr.shape) == 4:
                arr[i, j, 0, 0] = int(decrypted_dc[idx])
            idx += 1

        jpeg_dict['coef_arrays'] = coef_arrays

        tmp_out = tmp_path + "_dec.jpg"
        jt.save(jpeg_dict, tmp_out)

        with open(tmp_out, 'rb') as f:
            result = f.read()

        os.unlink(tmp_path)
        os.unlink(tmp_out)

        return jsonify({
            "status": "success",
            "decrypted_image": result.hex()
        })

    except Exception as e:
        import traceback
        traceback.print_exc()
        return jsonify({"status": "error", "error": f"Lỗi giải mã: {str(e)}"}), 500


if __name__ == '__main__':
    print("🚀 Server Selective Encryption JPEG đang chạy tại http://127.0.0.1:5000")
    app.run(debug=True, port=5000)