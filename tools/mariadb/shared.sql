-- Общая база двух программ (tools/test-mariadb.sh): у каждой свой
-- пользователь, права только на свои таблицы и без DDL. Пароли — для теста.
-- Засев идёт через --bootstrap: один оператор — одна строка.
CREATE DATABASE shop;
CREATE DATABASE hog;
CREATE TABLE shop.account (id INT PRIMARY KEY, balance DECIMAL(12,2) NOT NULL) ENGINE=InnoDB;
CREATE TABLE shop.ledger (id BIGINT AUTO_INCREMENT PRIMARY KEY, src INT NOT NULL, dst INT NOT NULL) ENGINE=InnoDB;
CREATE TABLE hog.rows_ (id INT PRIMARY KEY, v INT NOT NULL) ENGINE=InnoDB;
INSERT INTO shop.account WITH RECURSIVE n AS (SELECT 1 AS i UNION ALL SELECT i + 1 FROM n WHERE i < 100) SELECT i, 1000 FROM n;
INSERT INTO hog.rows_ WITH RECURSIVE n AS (SELECT 1 AS i UNION ALL SELECT i + 1 FROM n WHERE i < 900) SELECT i, 0 FROM n;
FLUSH PRIVILEGES;
CREATE USER 'shop'@'127.0.0.1' IDENTIFIED BY 'shop-test' WITH MAX_USER_CONNECTIONS 8 MAX_STATEMENT_TIME 10;
GRANT SELECT, INSERT, UPDATE, DELETE ON shop.* TO 'shop'@'127.0.0.1';
CREATE USER 'hog'@'127.0.0.1' IDENTIFIED BY 'hog-test' WITH MAX_USER_CONNECTIONS 8 MAX_STATEMENT_TIME 10;
GRANT SELECT, INSERT, UPDATE, DELETE ON hog.* TO 'hog'@'127.0.0.1';
