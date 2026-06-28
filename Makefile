# Multi-Tenant Access Control — developer entrypoints (D-32).
# `make up` / `make seed` / `make test` / `make migrate` / `make proto`.

COMPOSE := docker compose -f deploy/docker-compose.yml
SQLC    := $(shell go env GOPATH)/bin/sqlc
BUF     := $(shell go env GOPATH)/bin/buf

.PHONY: help up down seed test test-short build lint sqlc migrate proto

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2}'

up: ## Bring up Postgres + Redis + auth service (docker-compose)
	$(COMPOSE) up -d --build

down: ## Tear down the stack and volumes
	$(COMPOSE) down -v

seed: ## Run the idempotent seed (tenants acme+globex, admins, base roles)
	go run ./cmd/seed

test: ## Full suite incl. real Postgres + Redis via testcontainers
	go test ./... -count=1

test-short: ## Unit-only fast subset (no containers)
	go test ./... -short -count=1

build: ## Compile all packages
	go build ./...

lint: ## Run golangci-lint
	golangci-lint run ./...

sqlc: ## Regenerate type-safe DB code from queries.sql
	$(SQLC) generate

migrate: ## Apply goose migrations (the auth binary also migrates at boot, D-14)
	@echo "migrate: migrations apply automatically at service boot via goose NewProvider;"
	@echo "         for a standalone run, set APP_MIGRATIONS_DATABASE_URL and run the auth binary."

proto: ## Protobuf lint + codegen (buf, committed gen/, D-04)
	$(BUF) lint
	$(BUF) generate
