"""
rasp_agent.py — Middleware RASP simplificado (Flask/WSGI) para la aplicación objetivo
Fase 4 del Taller WAAP (RASP)

Este agente intercepta la CONSTRUCCIÓN FINAL de operaciones sensibles
(en este ejemplo, una consulta SQL) con visibilidad del contexto de
ejecución real -- es decir, después de cualquier decodificación,
concatenación o normalización que haya ocurrido dentro de la app,
incluso si el payload llegó fragmentado o codificado y evadió el
motor de reglas perimetral (Fase 2) y el módulo de IA/ML (Fase 3).
"""
import os
import re
import functools
import logging
import time

from flask import Flask, request, abort

SQLI_PATTERN = re.compile(r"(\bUNION\b|\bOR\b\s+1=1|--|;\s*DROP\b)", re.I)

logging.basicConfig(
    filename="logs/rasp.log",
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)
logger = logging.getLogger("rasp")


def rasp_guard_query(query_builder_func):
    """Decorador que envuelve la construcción real de la consulta SQL
    dentro de la aplicación, con visibilidad del valor final ya
    concatenado -- después de cualquier decodificación previa."""

    @functools.wraps(query_builder_func)
    def wrapper(*args, **kwargs):
        final_query = query_builder_func(*args, **kwargs)
        if SQLI_PATTERN.search(final_query):
            logger.warning(
                "RASP: consulta SQL bloqueada en tiempo de ejecucion: %s",
                final_query,
            )
            abort(403, description="Operacion bloqueada por RASP")
        return final_query

    return wrapper


@rasp_guard_query
def build_login_query(username, password):
    # Ejemplo deliberadamente vulnerable a nivel de construcción de la
    # consulta; el RASP intercepta el resultado final antes de ejecutarlo.
    return f"SELECT * FROM users WHERE user='{username}' AND pass='{password}'"


# --- Demo mínima para las pruebas de la Fase 4 ------------------------
# Permite reproducir el caso de "payload fragmentado en múltiples
# parámetros" descrito en el punto 4.2.1 del taller: cada parámetro por
# separado no dispara el motor de reglas, pero la concatenación final sí.

app = Flask(__name__)


@app.route("/health")
def health():
    # Usado por el HEALTHCHECK del Dockerfile
    return {"status": "up"}, 200


@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    start = time.perf_counter()
    query = build_login_query(username, password)  # el RASP actúa aquí
    elapsed_ms = (time.perf_counter() - start) * 1000
    logger.info("Consulta permitida en %.2f ms: %s", elapsed_ms, query)
    return {"status": "ok", "query_preview": query}, 200


if __name__ == "__main__":
    # Ejecutar desde la raíz del repo: python app/rasp_agent.py
    # Probar con:
    #   curl -X POST http://localhost:5000/login -d "username=admin&password=x"
    #   curl -X POST http://localhost:5000/login -d "username=' OR 1=1--&password=x"
    # Por defecto solo escucha en localhost (Semgrep marca 0.0.0.0 como
    # A01 - Broken Access Control). En Docker se usa RASP_HOST=0.0.0.0
    # para poder publicar el puerto.
    app.run(host=os.environ.get("RASP_HOST", "127.0.0.1"), port=5000)
