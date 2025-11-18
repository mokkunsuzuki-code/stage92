# stage92_client.py
#
# コンソールから入力したメッセージを、
# QKD鍵から導出した AES-GCM 鍵で暗号化し、
# Stage92 サーバーに TCP で送信するクライアント。

import socket

from aes_utils import load_qkd_key, derive_aes_key, encrypt_with_aes_gcm
from protocol import build_packet

HOST = "localhost"
PORT = 9000


def main() -> None:
    print("=== Stage92 クライアント（QKD鍵 × AES-GCM × TCP）===")
    message = input("送信するメッセージを入力してください：\n> ").strip()

    if not message:
        print("⚠ メッセージが空です。終了します。")
        return

    # 1. QKD鍵 → AES鍵
    try:
        qkd_key = load_qkd_key()
    except FileNotFoundError as e:
        print("❌ final_key.bin が見つかりません。Stage90 からコピーしてください。")
        print(e)
        return

    aes_key = derive_aes_key(qkd_key)
    print("✅ QKD鍵から AES-256 鍵を導出しました。")

    # 2. メッセージを暗号化
    plaintext = message.encode("utf-8")
    nonce, ciphertext = encrypt_with_aes_gcm(plaintext, aes_key)

    print(f"\n🔑 nonce 長: {len(nonce)} バイト")
    print(f"🔐 ciphertext 長: {len(ciphertext)} バイト")

    # 3. プロトコルパケットを組み立て
    packet = build_packet(nonce, ciphertext)
    print(f"📦 送信パケット長: {len(packet)} バイト")

    # 4. サーバーへ送信
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            print(f"\n📤 サーバー {HOST}:{PORT} に接続しています...")
            s.connect((HOST, PORT))
            s.sendall(packet)
    except OSError as e:
        print(f"❌ 送信中にエラーが発生しました: {e}")
        return

    print("✅ 送信完了しました。Stage92 クライアントを終了します。")


if __name__ == "__main__":
    main()

