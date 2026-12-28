#!/bin/sh
set -eu
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres <<'SQL'
\getenv migrator_password DEV_MIGRATOR_PASSWORD
\getenv api_password DEV_API_PASSWORD
\getenv worker_password DEV_WORKER_PASSWORD
\getenv operator_password DEV_OPERATOR_PASSWORD
\getenv provisioner_password DEV_PROVISIONER_PASSWORD
\getenv keycloak_password DEV_KEYCLOAK_DB_PASSWORD
CREATE ROLE flenoq_migrator LOGIN PASSWORD :'migrator_password';
CREATE ROLE flenoq_api LOGIN PASSWORD :'api_password';
CREATE ROLE flenoq_worker LOGIN PASSWORD :'worker_password';
CREATE ROLE flenoq_operator LOGIN PASSWORD :'operator_password';
CREATE ROLE flenoq_provisioner LOGIN CREATEDB CREATEROLE NOINHERIT PASSWORD :'provisioner_password';
CREATE ROLE flenoq_keycloak LOGIN PASSWORD :'keycloak_password';
CREATE DATABASE flenoq_system OWNER flenoq_migrator;
CREATE DATABASE flenoq_keycloak OWNER flenoq_keycloak;
REVOKE CONNECT ON DATABASE flenoq_system FROM PUBLIC;
GRANT CONNECT ON DATABASE flenoq_system TO flenoq_api, flenoq_worker, flenoq_operator;
SQL
