# iot_device_simulator.py
import socket
import time
import random

SERVER_HOST = '127.0.0.1'  # Localhost for testing; replace with actual IP for real use
SERVER_PORT = 9000

def generate_sensor_data():
    return {
        "temperature": round(random.uniform(20.0, 30.0), 2),
        "humidity": round(random.uniform(40.0, 60.0), 2)
    }

def main():
    while True:
        data = generate_sensor_data()
        message = f"{data['temperature']},{data['humidity']}"
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.connect((SERVER_HOST, SERVER_PORT))
                s.sendall(message.encode())
                print(f"[Client] Sent: {message}")
        except Exception as e:
            print(f"[Client] Error: {e}")
        
        time.sleep(5)  # Send data every 5 seconds

if __name__ == "__main__":
    main()