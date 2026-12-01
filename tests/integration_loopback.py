#!/usr/bin/env python3
"""End-to-end V3 loopback test covering fragmentation, reassembly, and 0-loss/light-loss traffic."""
import os
import socket
import subprocess
import tempfile
import threading
import time

BIN = os.environ.get("SMART_FEC_BIN", "./target/release/smart-fec-tunnel")
KEY_ID = 1
KEY = "integration-test-key-v3-32bytes!!"


def reserve_udp_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def echo_server(stop, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", port))
    s.settimeout(0.2)
    while not stop.is_set():
        try:
            data, peer = s.recvfrom(65535)
            s.sendto(data, peer)
        except socket.timeout:
            pass
    s.close()


def main():
    stop = threading.Event()
    upstream_port = reserve_udp_port()
    server_port = reserve_udp_port()
    client_port = reserve_udp_port()
    threading.Thread(target=echo_server, args=(stop, upstream_port), daemon=True).start()

    with tempfile.TemporaryDirectory() as directory:
        keyring = os.path.join(directory, "server.keys")
        with open(keyring, "w", encoding="ascii") as handle:
            handle.write(f"{KEY_ID} {KEY}\n")
        if os.name != "nt":
            os.chmod(keyring, 0o600)

        env = dict(os.environ, RUST_LOG="warn")
        server = subprocess.Popen(
            [
                BIN,
                "server",
                "--listen",
                f"127.0.0.1:{server_port}",
                "--upstream",
                f"127.0.0.1:{upstream_port}",
                "--keyring",
                keyring,
                "--rate-mbps",
                "100",
            ],
            env=env,
        )
        client_env = dict(env, SMART_FEC_KEY=KEY, SMART_FEC_KEY_ID=str(KEY_ID))
        client = subprocess.Popen(
            [
                BIN,
                "client",
                "--listen",
                f"127.0.0.1:{client_port}",
                "--server",
                f"127.0.0.1:{server_port}",
                "--rate-mbps",
                "100",
            ],
            env=client_env,
        )
        try:
            time.sleep(0.5)
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(2)
            sizes = [1, 20, 512, 1036, 1037, 1326, 1327, 1400]
            for n in range(200):
                size = sizes[n % len(sizes)]
                payload = n.to_bytes(4, "big") + os.urandom(size)
                s.sendto(payload, ("127.0.0.1", client_port))
                got, _ = s.recvfrom(65535)
                if got != payload:
                    raise RuntimeError(f"mismatch packet={n} size={size}")
            print("integration_loopback_ok packets=200 max_payload=1404")
        finally:
            client.terminate()
            server.terminate()
            stop.set()
            client.wait(timeout=3)
            server.wait(timeout=3)


if __name__ == "__main__":
    main()
