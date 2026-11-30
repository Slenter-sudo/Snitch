# Snitch

**Every API needs a snitch.** Snitch finds the places where one user of an API can see or change another user's data, or do what only an admin may do, and proves each one with a real request.

**Демо-відео:** [дивитися на Google Диску](https://drive.google.com/drive/folders/1RX6O3jEIl5kzH1YFbqCsNCRzPFS8J8E0?usp=sharing)

## Що робить Snitch

Уявіть інтернет-магазин. Ви заходите у свій акаунт, відкриваєте своє замовлення номер 41, а потім просто міняєте в адресі 41 на 42. І бачите чуже замовлення: чужу адресу, чужі покупки. Це і є дірка, яку шукає Snitch.

Ви даєте Snitch код застосунку на FastAPI і адресу, де він запущений. Далі він усе робить сам:

1. **Читає код.** Знаходить усі маршрути й моделі даних і розбирається, кому що належить: замовлення — покупцю, чек — тому, хто платив.
2. **Вирішує, хто що має право робити.** Для кожної дії він думає про чотирьох людей: власника, іншого користувача, адміністратора і того, хто взагалі не увійшов. Це вирішує мовна модель (LLM), а якщо ключа до неї немає, то вбудовані правила.
3. **Створює справжніх тестових користувачів** і ховає в даних кожного свій секрет, наприклад `MARKER-3fe49b`.
4. **Пробує кожну дію від імені кожного.** Наприклад, користувач Б просить замовлення користувача А.
5. **Показує результат у таблиці**, яка заповнюється наживо в браузері:
   - 🔴 **червоне**: витік доведено. Секрет А потрапив до Б, або Б справді змінив чуже.
   - 🟢 **зелене**: доведено, що захищено. Застосунок відмовив.
   - ⚪ **сіре**: не вдалося довести ні те, ні інше, і Snitch пише чому. Він ніколи не вгадує.

На червоній клітинці видно відповідь сервера (якщо витік видно в ній, секрет підсвічено) і підказку, як виправити. Для більшості червоних клітинок є ще й готовий скрипт: його можна вставити в термінал і побачити витік на власні очі.

## Навіщо це потрібно

Коли API «зливає» дані, найчастіше винен саме доступ: застосунок не перевіряє, *чиє* це. У списку найнебезпечніших проблем API від [OWASP](https://owasp.org/API-Security/editions/2023/en/0x11-t10/) доступ до чужих об'єктів (BOLA) стоїть на першому місці, а доступ до чужих функцій, наприклад адмінських (BFLA), на п'ятому.

Такі дірки важко помітити. Сам запит цілком правильний, неправильно лише те, *хто* його надсилає. Звичайні сканери шукають «погані» дані в запиті, тож тут нічого не бачать. Щоб знайти таку дірку, треба знати, хто що має право робити, і мати хоча б двох справжніх користувачів. Вручну це довго, а інструменти, які вгадують, засипають хибними тривогами. Snitch робить усе це сам і називає щось витоком, тільки коли має доказ.

## Наскільки добре він працює

Ми перевірили Snitch скриптом `evaluation/score.py` на чотирьох невеликих застосунках, які написали самі й знаємо всі їхні дірки: рахунки, клініка, магазин і бізнес-застосунок, де рахунки належать компаніям. Кожен застосунок ми сканували з дірками і з виправленими, а бізнес-застосунок ще й утретє: коли всі користувачі — колеги з однієї компанії і дірок немає взагалі. Будь-яка червона клітинка там, де дірок немає, рахувалася як хибна тривога.

У чотирьох застосунках разом 11 дір. Деякі дірки видно в кількох клітинках таблиці (наприклад, чужий чек може прочитати і інший користувач, і той, хто не увійшов), тому червоних клітинок має бути 15.

- **З мовною моделлю:** знайдено всі 11 дір (15 з 15 клітинок), жодної хибної тривоги. Увесь прогін — близько 30 000 токенів, приблизно 1 цент.
- **Тільки вбудовані правила:** знайдено 8 з 11 дір (10 з 15 клітинок), теж без хибних тривог.

Чесно: це наші власні застосунки, а не сторонній бенчмарк.

Це рання версія, зроблена для конкурсу. Що поки не працює, описано в кінці (англійською, як і решта інструкції).

## Setup

You need Python 3.10 or newer. The `python3` that comes with macOS is 3.9, which is too old; install a newer one from python.org or Homebrew (`brew install python@3.12`). If you use an old Python by mistake, `cli.py` tells you so.

macOS / Linux:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Windows (PowerShell):

```powershell
py -3.12 -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

If PowerShell says running scripts is disabled, run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` first. It only applies to that window.

Activate the environment in every new terminal window before running the commands below. All other commands are the same on every system.

## Run the demo

You need two terminal windows.

**1. Start the demo app** (terminal 1). It has two security holes on purpose, so only run it on your own computer.

```bash
uvicorn target_app.main:app --host 127.0.0.1 --port 8000
```

**2. Run Snitch** (terminal 2).

```bash
python cli.py run --repo . --url :8000
```

The results page opens in your browser and fills up while the scan runs. Red means a leak, green means safe, grey means unknown. Click a red square to see the server's answer with the secret highlighted, and commands you can copy into a terminal to see the leak yourself. Those commands make their own victim user and object, so they still work after the demo app was restarted. Press Ctrl+C to stop.

You should see 3 red squares: the second user can read the first user's invoice, and both users can make themselves admin.

The admin column is grey because Snitch does not know the admin password. To check it too:

```bash
python cli.py run --repo . --url :8000 --admin-email admin@demo.local --admin-password admin-demo-pass
```

**3. Fix the app and scan again.** Stop the demo app with Ctrl+C in terminal 1 and start the fixed version:

macOS / Linux:

```bash
FIXED=1 uvicorn target_app.main:app --host 127.0.0.1 --port 8000
```

Windows (PowerShell):

```powershell
$env:FIXED="1"; uvicorn target_app.main:app --host 127.0.0.1 --port 8000
```

On Windows this setting stays on in that window. To go back to the vulnerable version, run `Remove-Item Env:FIXED` before starting the app again.

Run step 2 again: now every square that was red turns green.

The requests themselves take under a second, so the page shows the results 0.15 s apart to make them easy to follow. With an LLM key the whole run takes longer: deciding who may do what and writing the fix suggestions took 10 to 60 seconds per demo app (`evaluation/results.md`); `--matrix` skips the first part. Add `--pace 0` for the real speed, `--no-open` if you want to open the link yourself, or `--no-live` to only print the result.

**Using your own tokens.** If the app's sign-up can't be driven by code, give Snitch two existing users' tokens instead. It skips sign-up, still plants its own objects, and skips role changes so your real accounts keep their roles.

> **Warning:** with `--tokens` the test objects Snitch creates (invoices, orders… with `MARKER-…` / `PROBE-…` text in them) are made **in those real accounts and stay there**; Snitch does not delete them afterwards. Writes it tests (PUT, PATCH, DELETE) only touch objects it made itself, but they are made in your accounts too. Use test accounts on a test copy of the app, not your own accounts on a live site.

```bash
python cli.py run --repo . --url :8000 --tokens userA=<token> userB=<token>
```

Before anything slow or paid (the LLM), Snitch checks that the app answers at `--url`, that the tokens are well formed (two, different), and that the admin login works if you gave one, so a typo costs no LLM tokens.

You can also add `admin=<token>`, put the same `KEY=VALUE` lines (or a JSON object) in a file and pass `--tokens-file`, or set `SNITCH_TOKENS`. If the app answers 401 when Snitch plants its objects with a token, the scan stops and says which token was not accepted. It also stops when userA and userB turn out to be the same account (the same token twice, or two logins of one user), because then every "other" square would be the owner reading their own data. A token that stops working later turns its squares grey, and the console warns you.

To look at a saved result later, serve the folder:

```bash
python -m http.server 8080 --bind 127.0.0.1
```

Then go to http://127.0.0.1:8080/viewer/. For the saved example: http://127.0.0.1:8080/viewer/?src=../demo/results.frozen.json

## What is in the repo

- `cli.py` runs the whole scan.
- `target_app/` is the demo app with the planted holes ([more](target_app/README.md)).
- `extractor/` reads the app's code (without running it) and lists its routes in `facts.json`.
- `inference/` decides who should be allowed to do what (`intended_matrix.json`). With an LLM key in `.env` (`SNITCH_LLM_API_KEY`, plus `SNITCH_LLM_BASE_URL` and `SNITCH_LLM_MODEL` for any OpenAI-compatible provider such as Groq; `OPENAI_API_KEY` also works) it asks a small LLM; without one it uses simple rules. With `--matrix` it uses a saved `intended_matrix.json` instead. The console says which one was used. To run with the rules only although `.env` has a key, set the key to `off` for that run: `SNITCH_LLM_API_KEY=off python cli.py run ...` (PowerShell: `$env:SNITCH_LLM_API_KEY="off"` first; `Remove-Item Env:SNITCH_LLM_API_KEY` brings the key from `.env` back). `off`, `none` or an empty value mean "no LLM", for the fix suggestions too.
- `provisioner/` creates the test users and plants the secrets.
- `engine/` sends the requests, up to 50 at the same time, and runs the live page.
- `oracle/` decides for each answer: leak, safe or unknown. The LLM never decides this.
- `viewer/` is the results page ([more](viewer/README.md)).
- `contracts/` describes the JSON files that the parts pass to each other ([more](contracts/README.md)).
- `demo/` has a saved scan result, so the results page can be shown without running a scan.
- `demo_apps/` has three more demo apps with known holes: a clinic, a shop ([more](demo_apps/shop/README.md)) and a B2B invoicing service (below). Scan them with `--repo demo_apps/<name>`.
- `evaluation/` measures precision, recall and LLM cost on the demo apps (`python evaluation/score.py`; it rewrites `evaluation/results.json` and `results.md`).
- `tests/` has the tests. They start what they need by themselves.
- `reporter/` writes, for each red square, commands you can paste into a terminal to see the leak yourself, and a suggested one-line fix.
- `conftest.py` lets the tests import the project, and `requirements.txt` lists the packages.

The scan writes these files to `output/` (Git ignores this folder):

- `facts.json`: routes found in the code
- `intended_matrix.json`: who should be allowed to do what
- `seed.json`: which user owns which object and secret
- `results.json`: the result for each check, with the request to repeat it
- `coverage.json`: the coverage line and the routes that were not tested

## Objects that belong to a company (B2B)

In a B2B app an invoice often has `client_id`, `company_id` or `tenant_id` instead of a person's `owner_id`: it belongs to a company, and colleagues of that company may share it. The code alone cannot tell "each user has their own company" from "colleagues share one", so Snitch looks at what the app put on its two test users' objects while it scans (the "company check" lines in the console):

- **Different companies, and the app keeps them apart** (its list, like `GET /invoices`, shows each user only their own company's objects): another company's user must not use the object, so a missing company check is red. A list that only shows what the viewer posted is no proof: neither `/jobs/mine` nor a plain `GET /jobs` whose code compares who posted the object (`job.posted_by == me.id`) and not the company. Different tenants (`tenant_id`) need no list: one tenant never sees another's data, so the hole is red anyway (unless a list shows both tenants' objects). Fix suggestions then compare companies (`invoice.client_id != me.client_id`), never the company with the user's id.
- **Different companies, but nothing shows the app keeps them apart** (the list shows both, or there is no list): nothing changes. Objects of different companies can be public on purpose, like jobs on a job board.
- **The same company** (the test users are colleagues): reading each other's objects is allowed; a change the app lets a colleague make is grey (maybe meant, maybe a hole), never red, while a refusal is still green.

Objects with a person owner, also through a parent (a note owned through its project's `owner_id`), are not touched by this. The demo is `demo_apps/b2b`: two holes, `FIXED=1` closes them, and `ONE_COMPANY=1` makes every sign-up join one company (then no cell may be red):

```bash
uvicorn --app-dir demo_apps/b2b app:app --port 8040
python cli.py run --repo demo_apps/b2b --url :8040 --admin-email support@b2b.local --admin-password support-b2b-pass --output output/b2b
```

## Tests

```bash
python -m pytest
```

## What does not work yet

- Fix suggestions are one line each. With an LLM key they come from `SNITCH_FIX_MODEL` (or, if that is not set, the same model as `SNITCH_LLM_MODEL`); without a key, from simple rules. The LLM is sent the route's code and the server's answer, so with `--tokens` on a real app it may see real data.
- Test users are created through `POST /signup` and `POST /login` with an email and a password. Apps that sign up another way need `--tokens`.
- Object ids can be numbers or strings (UUIDs, slugs), as long as the app's answer has them under `id`.
- Whose an object is: `owner_id`, `user_id`, `author_id` and the like. Fields like `customer_id`, `client_id`, `member_id`, `account_id` or `tenant_id` count too, but only when they name a person: the app has no model of that name (a shop's `customer_id` is the user), or that model looks like a user (it has an email or password). `client_id` pointing to a company (`Client(name, vat)`) is not an owner, so colleagues of one company reading each other's invoices are not red. `client_id`, `account_id` and `tenant_id` without any such model in the code are not taken as an owner either (they name a company as often as a person): the company check above decides, so colleagues of one tenant reading each other's invoices are not red. With the LLM it may still decide they are owners.
- In a repository with several FastAPI apps, Snitch scans one: the first `main.py` / `app.py` (else the first file) that has routes, and the console names the others. To scan another one, pass its folder as `--repo`. Only the scanned app's routers count; another service's routers are skipped, and the console names them too.
- If a normal user may not create an object (hiring is for managers only, say) and you passed the admin login, the admin creates it, so the tests on it (changing a salary) still run.
- Routes with more than one id in the path (like `/projects/{project_id}/notes/{id}`) stay grey.
- Only FastAPI apps are supported. Routes on `APIRouter`s are found with their prefixes (`APIRouter(prefix=...)`, `include_router(..., prefix=...)`, routers in other files, also outside the app's folder, and routers inside routers; `FastAPI(dependencies=[...])` counts for every route) when the prefix is written as plain text in the code; a prefix built at run time (from a setting, say) is not. A router that is never included in the app is skipped, because the app does not serve its routes, and the console says so (unless routers are included in a way Snitch cannot follow, like a loop; then all are kept, with a warning). If Snitch still calls a wrong path and the app answers 404, Snitch repeats the request as the object's owner: if the owner gets 404 too, the square stays grey, never green.
- A route counts as "needs a login" only when one of its dependencies checks the caller: it reads the `Authorization` header, uses a FastAPI security scheme, answers 401 / 403, or has a login word in its name (`get_current_user`, `require_admin`, `verify_jwt`). Names are compared word by word, and a word like `db`, `session`, `repo` or `settings` means "hands out a resource", so `Depends(get_db)` or `Depends(get_user_db)` alone does not count.
- Role changes (BFLA) are found for routes that end in `/role`. Other kinds of admin-only actions are only checked by reading them, not by trying them.
- A square turns red or green only on proof; everything else stays grey. So a read that is answered with 200 but without the planted secret is grey (the app may have shown the object in a form Snitch cannot see), and so is a 401 for a logged-in test user (its token was not accepted).
- After a write (PUT, PATCH, POST on an object) Snitch reads the object as its owner before and after. It is red when the read shows the `PROBE-…` word the write put in, when a field changed, or when the write's own answer shows a value Snitch sent in a field the read never shows. It is never green: if no change is seen (for example the app does not show that field), the square stays grey. The same goes for a DELETE the app accepted: it is red when the owner then gets 404 or a field changed (a soft delete such as `"deleted": true`), and grey when the object reads the same, because a soft delete can hide its flag.
- A role change (a user making itself admin) is checked as the admin if you passed the admin login; otherwise Snitch logs the changed user in again and tries an admin-only route with the fresh token. That matters when the role is stored in the token (a JWT): the old token still says "user" even after the database says "admin". Without a GET route for the object the change often cannot be checked, and the square stays grey unless the answer shows the planted secret.
- On "owner" squares the owner's own `MARKER-…` proves nothing (they may see it), so a red owner square (a normal user doing a staff-only thing to their own object) needs a proven change.
- The LLM's answers vary a little between runs. For a live demo, scan once, keep `output/intended_matrix.json`, and pass it with `--matrix` (same answers every time, no LLM wait).

## Safety

- Run the demo app only on `127.0.0.1`.
- Only scan apps that you own or have permission to test.
- Real tokens and passwords are never written to files.
- The results page shows server answers as plain text, so a malicious answer cannot run code in your browser.
