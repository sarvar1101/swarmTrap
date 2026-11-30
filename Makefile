SHELL := /bin/bash
PYTHON := python3
PNPM := pnpm

.PHONY: all dev test build attack clean install

all: test build

install:
	@echo "[*] Installing Python dependencies..."
	$(PYTHON) -m pip install -e "./backend[dev]"
	@echo "[*] Installing Frontend dependencies..."
	cd frontend && $(PNPM) install

dev:
	@echo "[*] Launching SwarmTrap in development mode..."
	@echo "[*] Backend -> http://localhost:8000"
	@echo "[*] Frontend -> http://localhost:5173"
	@trap 'kill 0' EXIT; \
	$(PYTHON) -m uvicorn backend.main:app --host 0.0.0.0 --port 8000 & \
	cd frontend && $(PNPM) run dev --host 0.0.0.0 --port 5173 & \
	wait

test:
	@echo "[*] Running backend unit & integration test suite..."
	$(PYTHON) -m pytest tests/test_swarm.py -v

build:
	@echo "[*] Building frontend production bundle..."
	cd frontend && $(PNPM) run build

attack:
	@echo "[*] Launching standalone CLI Red-Team Attacker Bot..."
	PYTHONPATH=. $(PYTHON) backend/simulator/red_team_bot.py $(SCENARIO)

clean:
	@echo "[*] Cleaning temporary files and caches..."
	rm -rf frontend/dist .pytest_cache
	find . -type d -name __pycache__ -exec rm -rf {} +
