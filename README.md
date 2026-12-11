## Setup

From the repository root, create a Python 3 virtual environment and install the dependencies:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r scripts/requirements.txt
```

## Labs

## `lab_sql_injection.py`

```bash
python scripts/lab_sql_injection.py <LAB_URL>
```

## `lab_auth_fails_open.py`

```bash
python scripts/lab_auth_fails_open.py <LAB_URL>
```

## `lab_session_id_auth.py`

```bash
python scripts/lab_session_id_auth.py <LAB_URL> --range N
```
