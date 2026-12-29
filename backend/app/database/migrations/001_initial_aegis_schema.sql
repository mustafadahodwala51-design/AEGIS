-- Migration 001: Initial AEGIS 16-table schema
-- Applies cleanly on SQLite (default: backend/data/aegis.db) and PostgreSQL/Supabase.
-- Run programmatically via: python app/database/migrations/run_migrations.py

-- See ../schemas/aegis_schema.sql for full DDL specification.
-- SQLAlchemy metadata creation + baseline policy/scenario seeding are performed by run_migrations.py.
