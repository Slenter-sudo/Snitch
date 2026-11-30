DATA CONTRACTS

This folder describes the three JSON files that the parts of Snitch use to talk to each other. Each part reads one file and writes the next one. If everyone sticks to these shapes, the parts can be built at the same time by different people.

The flow is simple:

1. The extractor reads the app's code and writes facts.json.
2. The inference agent reads facts.json and writes intended_matrix.json.
3. The engine and the oracle read intended_matrix.json, test the app with real requests, and write results.json.
4. The viewer (the results page) reads results.json and draws the matrix.

Example versions of all three files are in this folder (facts.example.json, intended_matrix.example.json, results.example.json). Real scan output is not committed to Git. It goes into the output folder, which is ignored by Git.


WORDS WE ALL USE THE SAME WAY

Roles (who makes the request):
- owner: the user who owns the object
- other: a different, normal user
- admin: an administrator
- anon: someone who is not logged in

Intended (what should happen): ALLOW or DENY.

Status (the verdict of one test): BREACH, SAFE or UNKNOWN.

Method (the HTTP method): GET, POST, PUT, PATCH or DELETE.

Please use these exact words everywhere and do not invent new ones.


1. facts.json

This file only states facts about the code. The extractor writes down what it finds. It never decides who is allowed to do what. The same code always gives the same file.

At the top there are three things:
- app: which framework the app uses and where its main file is
- models: the database tables found in the code
- routes: all the endpoints found in the code

Each model has:
- name: for example Invoice
- fields: the names of its fields
- ownership_field: the field that says whose object it is, such as owner_id. It is null if there is none.

Each route has:
- route: the path, for example /invoices/{id}
- method: the HTTP method
- object: which model the route works on. It is null for routes like /login.
- path_params: the variables in the path, for example id
- request_model: the name of the request body model, or null
- requires_auth: true if the route needs a logged-in user
- guards: the checks that run first, for example get_current_user
- ownership_field: copied from the model, so each route stands on its own
- source: the file and line where the route is defined


2. intended_matrix.json

This file says what should happen. It is a list, and each item is one cell of the matrix: one object, one action and one role. It is written by the LLM, so it is an opinion and not the truth. It is plain text on purpose, so a person can open it and fix mistakes before a scan.

Each item has:
- object: for example Invoice or User
- action: for example read, delete or update_role
- route: which endpoint to call for this cell
- method: which HTTP method to use
- role: owner, other, admin or anon
- intended: ALLOW or DENY
- reason: one sentence explaining why the LLM decided this
- confidence: a number from 0 to 1 showing how sure the LLM is. Cells below 0.7 are still tested like any other cell, but their reason starts with "[verify]" so a person checks the intention. Low confidence never turns a cell grey.

The route and method always match facts.json: if the LLM copies them wrong, Snitch takes them from the code (the object and action point to exactly one route). On routes without an object id (creating or listing), owner and other always get the same answer. To skip the LLM, pass a saved file with `--matrix`.


3. results.json

This file says what actually happened. It is a list with one item for every cell that was tested. The viewer draws the matrix straight from this file.

Each item has:
- object, action, route, method, role, intended: copied from intended_matrix.json
- status: the verdict. The viewer colors the cell from this field.
- http_status: the number the server answered with, for example 200 or 403. It is null if there was no answer.
- secret_found: true if a planted secret (MARKER-xxxx) the caller must not see showed up in the response. For DENY cells that is the target object's secret, except for the "owner" role: the owner may see their own MARKER, so on a route with an object id there is nothing to look for, and on a route without one (a list, say) it is the other user's MARKER. For ALLOW cells without an object id (for example a list), it is another user's secret, when that object type is private ("other" may not read it one by one); a list that shows it is a BREACH too.
- breach: true when the status is BREACH
- poc: the proof
- unknown_reason (only when status is UNKNOWN): a short, plain reason why the cell is grey, for example "no admin account: pass --admin-email and --admin-password" or "the app crashed (HTTP 500)".
- reason, confidence (optional): copied from intended_matrix.json, so the viewer can show why the cell was expected to be ALLOW or DENY and whether a person should check it.

The three possible statuses:
- BREACH: access that should have been blocked really happened. Either the planted secret leaked or an object was proven changed: deleted (or soft-deleted, with a visible flag), a role really changed, a read-back shows the PROBE-xxxx word the write put in, a field differs from the read before the write, or the write's own answer shows a value we sent in a field the read never shows.
- SAFE: the result matched the intention, and that is proven. Forbidden access was refused with 403, with 401 for someone not logged in, or with 404 on a path that names an object, when its owner does not get 404 on the same path (no other status counts as refused); or a forbidden role change was answered, but a fresh login of that user is still refused on an admin-only route (or the admin reads its role back unchanged); or allowed access worked. A forbidden write the app accepted (2xx) is never SAFE: a DELETE that seems to leave the object as it was may be a soft delete with a hidden flag.
- UNKNOWN: the cell was not tested, or its result proves nothing. For example: no matching object was found; the app answered 400, 422, 429 or 500; a forbidden read was answered 2xx but without the planted secret; a logged-in test user got 401 (its token was not accepted); the path answered 404 although nothing is hidden there (a route without an object id, or one its owner gets 404 on too: probably a wrong path); a write was accepted but no change could be seen. It is shown in grey and never hidden.

Note that status and http_status are two different things. Status is our verdict. http_status is only the raw number from the server.

The proof (poc) has three parts:
- curl: a command that repeats the request. Use <token> as a placeholder and never put a real token here.
- response: what the server answered, with the planted secret visible
- fix: a one-line suggestion for fixing the problem, filled in for red cells after all cells are tested (from the fix LLM, or from built-in hints without a key). Empty for other cells.
- repro (only on red cells that a brand-new user can repeat): {"bash": "...", "powershell": "..."}. Short scripts a judge can paste into a terminal: they sign up a new user through the app, log in, send the same request, and say what to look for (the leaked MARKER, or the new role). They never contain a Snitch token.


4. coverage.json

Written next to results.json. It makes the coverage honest: every route found in facts.json is either in the grid (results.json) or in the unmapped list here.

{
  "tested": 15,          cells with a real verdict (SAFE or BREACH)
  "unknown": 5,          grey cells (each has unknown_reason in results.json)
  "breaches": 3,
  "unmapped_count": 2,
  "unmapped": [          routes from facts.json that got no cells, with the reason
    {"method": "POST", "route": "/signup", "reason": "sign-up / login route (Snitch uses it to create the test users)"}
  ]
}

The viewer shows it under the matrix as: "15 tested · 2 unmapped · 3 breaches · 5 unknown", followed by the unmapped routes by name.


RULES

- Never put real tokens, passwords or API keys in any of these files.
- Response bodies come from the app we are scanning, so we cannot trust them. The viewer must escape them before showing them on the page.
- A contract can only be changed by both of us. Change the example file and this README in the same pull request, and let the other person approve it.
- Keep the field names exactly as written here. The viewer reads them literally.
