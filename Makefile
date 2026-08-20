.PHONY: up down train test demo

up:
	docker compose up --build

down:
	docker compose down -v

train:
	cd backend && python -m app.ml.anomaly

test:
	cd backend && python -m pytest ../tests -v

demo:
	curl -s http://localhost:8000/simulate/attack/all | python3 -m json.tool
