# cloud_server.py
import socket

HOST = '0.0.0.0'  # Accept connections from any IP
PORT = 9000

def main():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((HOST, PORT))
        s.listen()
        print(f"[Server] Listening on port {PORT}...")
        while True:
            conn, addr = s.accept()
            with conn:
                print(f"[Server] Connection from {addr}")
                data = conn.recv(1024)
                if data:
                    message = data.decode()
                    temperature, humidity = message.split(',')
                    print(f"[Server] Received data: Temperature={temperature}°C, Humidity={humidity}%")

if __name__ == "__main__":
    main()