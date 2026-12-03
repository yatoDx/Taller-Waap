"""
generate_traffic.py — Genera tráfico NORMAL contra Juice Shop y lo guarda
en logs/access_raw.csv (Fase 3.1 del Taller WAAP).

Simula la navegación de un usuario (catálogo, búsquedas, detalle de
productos, reseñas, intentos de login con credenciales inválidas) a
través del proxy WAAP, con pausas aleatorias entre peticiones, y escribe
cada petición con las columnas que espera extract_features.py:

    url, body, method, timestamp, ip, status

Solo usa la librería estándar (no necesita pandas), así que corre en
Windows aunque Smart App Control bloquee las DLL de pandas.

Uso (desde la raíz del repo, con docker compose arriba):
    python scripts/generate_traffic.py
    python scripts/generate_traffic.py --peticiones 500
    python scripts/generate_traffic.py --base http://localhost:3000   # sin WAAP

Ejecutar SOLO contra tu Juice Shop local.
"""
import argparse
import csv
import json
import os
import random
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

SEARCH_TERMS = [
    "apple", "banana", "juice", "orange", "lemon", "melon", "carrot",
    "smoothie", "t-shirt", "mug", "sticker", "coaster", "hoodie",
    "eggfruit", "strawberry", "raspberry", "green smoothie", "fruit press",
    "owasp", "lemon juice", "best juice", "card", "socks", "magnets",
]

STATIC_GETS = [
    "/",
    "/rest/languages",
    "/rest/admin/application-version",
    "/rest/admin/application-configuration",
    "/api/Quantitys/",
    "/api/Challenges/?name=Score%20Board",
    "/rest/captcha/",
    "/api/Feedbacks/",
    "/rest/memories/",
    "/rest/deluxe-membership",
]

FAKE_USERS = ["ana", "carlos", "maria", "pedro", "laura", "diego", "sofia"]


def build_request(rng: random.Random):
    """Devuelve (method, path, body_str) de una acción de navegación normal."""
    action = rng.choices(
        ["search", "product", "reviews", "static", "login", "basket"],
        weights=[35, 20, 15, 20, 5, 5],
    )[0]

    if action == "search":
        q = urllib.parse.quote(rng.choice(SEARCH_TERMS))
        return "GET", f"/rest/products/search?q={q}", ""
    if action == "product":
        return "GET", f"/api/Products/{rng.randint(1, 40)}", ""
    if action == "reviews":
        return "GET", f"/rest/products/{rng.randint(1, 40)}/reviews", ""
    if action == "login":
        user = rng.choice(FAKE_USERS)
        body = json.dumps({
            "email": f"{user}{rng.randint(1, 99)}@example.com",
            "password": f"Clave{rng.randint(1000, 9999)}",
        })
        return "POST", "/rest/user/login", body
    if action == "basket":
        return "GET", f"/rest/basket/{rng.randint(1, 5)}", ""
    return "GET", rng.choice(STATIC_GETS), ""


def send(base: str, method: str, path: str, body: str, timeout: float) -> int:
    data = body.encode() if body else None
    req = urllib.request.Request(base + path, data=data, method=method)
    req.add_header("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) TallerWAAP/1.0")
    req.add_header("Accept", "application/json, text/plain, */*")
    if body:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            resp.read()
            return resp.status
    except urllib.error.HTTPError as e:  # 401/403/404 siguen siendo tráfico válido
        return e.code


def main():
    p = argparse.ArgumentParser(description="Genera tráfico normal para la Fase 3")
    p.add_argument("--base", default="http://localhost:8080",
                   help="URL base (default: proxy WAAP en :8080)")
    p.add_argument("--peticiones", type=int, default=300,
                   help="número de peticiones (default: 300)")
    p.add_argument("--delay-min", type=float, default=0.5,
                   help="pausa mínima entre peticiones en s (default: 0.5)")
    p.add_argument("--delay-max", type=float, default=3.0,
                   help="pausa máxima entre peticiones en s (default: 3.0)")
    p.add_argument("--salida", default="logs/access_raw.csv")
    p.add_argument("--ip", default="127.0.0.1",
                   help="IP de origen que se registra en el CSV")
    p.add_argument("--seed", type=int, default=None)
    args = p.parse_args()

    rng = random.Random(args.seed)
    base = args.base.rstrip("/")

    # Comprobación previa: que la app responda
    try:
        send(base, "GET", "/", "", timeout=5)
    except Exception as e:
        sys.exit(f"[ERROR] No hay respuesta en {base}: {e}\n"
                 "        ¿Está arriba 'docker compose up -d'?")

    os.makedirs(os.path.dirname(args.salida) or ".", exist_ok=True)
    avg = (args.delay_min + args.delay_max) / 2
    print(f"[*] Enviando {args.peticiones} peticiones a {base} "
          f"(~{args.peticiones * avg / 60:.1f} min). Ctrl+C para cortar antes.")

    blocked = errors = written = 0
    with open(args.salida, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["url", "body", "method", "timestamp", "ip", "status"])
        try:
            for i in range(1, args.peticiones + 1):
                method, path, body = build_request(rng)
                ts = datetime.now().isoformat(timespec="seconds")
                try:
                    status = send(base, method, path, body, timeout=10)
                except Exception:
                    status = 0
                    errors += 1
                if status == 403:
                    blocked += 1
                w.writerow([path, body, method, ts, args.ip, status])
                f.flush()
                written += 1
                if i % 25 == 0:
                    print(f"    {i}/{args.peticiones}  (403: {blocked}, errores: {errors})")
                time.sleep(rng.uniform(args.delay_min, args.delay_max))
        except KeyboardInterrupt:
            print("\n[!] Cortado por el usuario.")

    print(f"[OK] {written} peticiones escritas en {args.salida}")
    if blocked:
        print(f"[!] {blocked} peticiones normales recibieron 403 del WAAP: "
              "son FALSOS POSITIVOS, anótalos para el informe.")


if __name__ == "__main__":
    main()
