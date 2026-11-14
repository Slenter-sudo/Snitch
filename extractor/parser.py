import json
from fastapi import FastAPI
from fastapi.routing import APIRoute

def extract_routes_to_facts(app: FastAPI, output_file: str = "facts.json"):
    print("Launching the static route extractor")
    facts = list()

    for route in app.routes:
        if isinstance(route, APIRoute):
            methods = list(route.methods) if route.methods else ["GET"]
            path_params = [param.name for param in route.dependant.path_params]
            fact = {
                "route": route.path,
                "method": methods[0],
                "path_params": path_params,
                "request_model": None,
                "ownership_field": None
            }
            facts.append(fact)

    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(facts, f, indent=4, ensure_ascii=False)

    print(f"{len(facts)} routes were found. The data has been saved to {output_file}")

if __name__ == "__main__":
    mock_app = FastAPI()

    @mock_app.post("/signup")
    def signup(): pass

    @mock_app.post("/login")
    def login(): pass

    @mock_app.get("/invoices/{id}")
    def get_invoices(id: int): pass

    @mock_app.put("/users/{user_id}/role")
    def update_role(user_id: int): pass

    extract_routes_to_facts(mock_app)
