CREATE DATABASE IF NOT EXISTS mfa_db;
USE mfa_db;

CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50) UNIQUE NOT NULL,
    password VARCHAR(255) NOT NULL,
    otp_secret VARCHAR(50) NOT NULL
);

-- Note: In a real application, passwords should be securely hashed.
-- This uses plain text passwords per prototype requirements.
INSERT INTO users (username, password, otp_secret) VALUES ('tracker', 'doomer3', 'JBSWY3DPEHPK3PXP');
