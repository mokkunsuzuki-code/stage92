# stage92_server.py
#
# QKD鍵から導出した AES-GCM 鍵を使って、
# クライアントから送られてきた暗号メッセージを復号して表示するサーバー。
#
# ・TCPで待ち受け
# ・1クライアント / 1メッセージを処理したら終了するシンプル版
#   → 後の段階で「複数メッセージ」「複数クライアント」に拡張しやすいよう設計。

import socket
from typing import Tuple

from aes_utils import load_qkd_key, derive_aes_key, decrypt_with_aes_gcm
from protocol import parse_packet, PROTOCOL_VERSION

HOST = "localhost"
PORT = 9000


def recv_all(conn: socket.socket, bufsize: int = 65535) -> bytes:
    """
    今回はシンプルに1回の send で収まる前提なので、
    1回 recv して、その結果を返す。
    将来の拡張では「長さを見てループで受信」に変える。
    """
    data = conn.recv(bufsize)
    return data


def main() -> None:
    # 1. QKD鍵を読み込み、AES鍵を導出
    try:
        qkd_key = load_qkd_key()
    except FileNotFoundError as e:
        print("❌ final_key.bin が見つかりません。Stage90 からコピーしてください。")
        print(e)
        return

    aes_key = derive_aes_key(qkd_key)
    print("✅ QKD鍵から AES-256 鍵を導出しました。")

    # 2. TCPサーバーを起動
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind((HOST, PORT))
            s.listen(1)
        except OSError as e:
            print(f"❌ ポート {PORT} をバインドできません: {e}")
            return

        print(f"✅ Stage92 サーバー待ち受け中: {HOST}:{PORT}")
        print("   （クライアントからの接続を待っています…）")

        conn, addr = s.accept()
        with conn:
            print(f"\n📡 クライアント接続: {addr}")

            packet = recv_all(conn)
            if not packet:
                print("⚠ 受信データが空でした。終了します。")
                return

            print(f"📦 受信パケット長: {len(packet)} バイト")

            # 3. プロトコルにしたがって解析
            try:
                version, nonce, ciphertext = parse_packet(packet)
            except ValueError as e:
                print(f"❌ パケット解析に失敗しました: {e}")
                return

            if version != PROTOCOL_VERSION:
                print(f"⚠ 想定外のプロトコルバージョンです: {version}")
                return

            print(f"🔑 nonce 長: {len(nonce)} バイト")
            print(f"🔐 ciphertext 長: {len(ciphertext)} バイト")

            # 4. AES-GCM で復号
            try:
                plaintext = decrypt_with_aes_gcm(nonce, ciphertext, aes_key)
            except Exception as e:
                print("❌ 復号に失敗しました（鍵が違う・改ざんなど）。")
                print(e)
                return

            # 5. 復号結果を表示
            try:
                message = plaintext.decode("utf-8")
            except UnicodeDecodeError:
                message = plaintext.decode("utf-8", errors="replace")

            print("\n📩 復号メッセージ:")
            print("----------------------------------------")
            print(message)
            print("----------------------------------------")
            print("\n✅ Stage92 サーバー処理を終了します。")


if __name__ == "__main__":
    main()
