"""
Utility script to test and verify MySQL connection and auto-create database if needed.
Usage:
    python setup_mysql.py
"""
import os
import sys
from dotenv import load_dotenv
import pymysql

load_dotenv()

DB_NAME = os.getenv('DB_NAME', 'secure_file_share')
DB_USER = os.getenv('DB_USER', 'root')
DB_PASSWORD = os.getenv('DB_PASSWORD', '')
DB_HOST = os.getenv('DB_HOST', 'localhost')
DB_PORT = int(os.getenv('DB_PORT', '3306'))

print("==================================================")
print("  SECURE FILE SHARING SYSTEM: MYSQL CONFIGURATION")
print("==================================================")
print(f"Target Host: {DB_HOST}:{DB_PORT}")
print(f"User:        {DB_USER}")
print(f"Database:    {DB_NAME}")
print("--------------------------------------------------")

try:
    print(f"Connecting to MySQL server at {DB_HOST}:{DB_PORT}...")
    conn = pymysql.connect(
        host=DB_HOST,
        port=DB_PORT,
        user=DB_USER,
        password=DB_PASSWORD,
        connect_timeout=5
    )
    print("Connection established successfully.")

    with conn.cursor() as cursor:
        print(f"Ensuring database '{DB_NAME}' exists...")
        cursor.execute(f"CREATE DATABASE IF NOT EXISTS `{DB_NAME}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;")
        cursor.execute("SHOW DATABASES;")
        dbs = [row[0] for row in cursor.fetchall()]
        if DB_NAME in dbs:
            print(f"SUCCESS: Database '{DB_NAME}' is ready.")
        else:
            print(f"WARNING: Database '{DB_NAME}' was not listed.")
    conn.close()
    print("--------------------------------------------------")
    print("MySQL setup check complete. You can now execute:")
    print("    python manage.py makemigrations")
    print("    python manage.py migrate")
    print("==================================================")

except pymysql.MySQLError as e:
    print(f"ERROR: Could not connect to MySQL server: {e}")
    print("\nTroubleshooting tips:")
    print("1. Ensure MySQL server (XAMPP / WAMP / MySQL Service) is running.")
    print("2. Check host, port, username, and password in your .env file.")
    print("3. In the meantime, the application automatically operates with SQLite fallback.")
    sys.exit(1)
