# db.py
import mysql.connector
from mysql.connector import Error

def get_db_connection():
    """
    Establish and return a connection to the MySQL database.
    Update the host, user, and password parameters to match your local setup.
    """
    try:
        connection = mysql.connector.connect(
            host='localhost',
            database='mfa_db',
            user='root',      # UPDATE with your MySQL username
            password='important'       # UPDATE with your MySQL password
        )
        if connection.is_connected():
            return connection
    except Error as e:
        print(f"Error while connecting to MySQL: {e}")
        return None
