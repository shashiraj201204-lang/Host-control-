"""XIRUS CLOUD - saari settings yahin. Ismein secrets hain: public GitHub pe upload mat karna.
Host par same naam ka environment variable set ho to wahi use hoga."""
import os

def env(name, default): return os.getenv(name, default)

APP_NAME = "XIRUS CLOUD"
SECRET_KEY = env("XIRUS_SECRET_KEY", "ba62880dbccc91ebc643ff1e0b62fe16f83ab1b7aba32380a1960c2d5a7705c0")
MASTER_PASSWORD = env("XIRUS_MASTER_PASSWORD", "shashi121")
CONTROL_API_KEY = env("CONTROL_API_KEY", "BlvJ6SnBvN6q--dXfBJd_siM6GKUJib_WOaEHNKkV1U")

DATABASE = {
    "host": env("DB_HOST", "mysql-xirusmodz.alwaysdata.net"),
    "port": int(env("DB_PORT", "3306")),
    "user": env("DB_USER", "xirusmodz"),
    "password": env("DB_PASS", "XIRUS@123"),
    "database": env("DB_NAME", "xirusmodz_krishnam"),
}

HOST = env("HOST", "0.0.0.0")
PORT = int(env("PORT", "8080"))
COOKIE_SECURE = env("COOKIE_SECURE", "0") == "1"  # HTTPS par "1" rakho
SESSION_HOURS = 8
HEARTBEAT_STALE_SECONDS = 300
