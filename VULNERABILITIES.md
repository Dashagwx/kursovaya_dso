# Карта намеренно внесённых уязвимостей

Приложение учебное. Уязвимости внесены специально, чтобы показать, какой
этап конвейера какую из них обнаруживает. Номера совпадают с таблицей угроз
в разделе 2.1 курсовой работы.

| ID  | Уязвимость | Файл | CWE | Кто должен найти | Тест-регрессия |
|-----|------------|------|-----|------------------|----------------|
| A1  | BOLA: чужой заказ по id | `app/api/orders.py::get_order` | CWE-639 | Экспертиза кода, DAST-сценарий | `test_a1_cannot_read_foreign_order` |
| A2  | SQL-инъекция в поиске | `app/api/orders.py::search_orders` | CWE-89 | SonarQube, ZAP, Schemathesis | `test_a2_search_is_not_injectable` |
| A2  | Инъекция команд ОС в экспорте | `app/api/admin.py::export_table` | CWE-78 | SonarQube | — |
| A3  | Захардкоженный секрет JWT | `app/config.py` | CWE-798 | SonarQube, Gitleaks | — |
| A3  | Токены без срока жизни | `app/config.py` | CWE-613 | Экспертиза кода | — |
| A4  | Mass assignment `role` | `app/api/users.py::update_me` | CWE-915 | Экспертиза кода, фаззинг | `test_a4_user_cannot_become_admin` |
| A5  | SSRF через `callback_url` | `app/tasks.py::notify_order_status` | CWE-918 | SonarQube | — |
| A6  | Нет лимита попыток входа | `app/api/auth.py::login` | CWE-307 | ZAP, тест | `test_a6_login_is_rate_limited` |
| A6  | Нет ограничения `per_page` | `app/api/orders.py::list_orders` | CWE-770 | Schemathesis | `test_a6_page_size_is_capped` |
| A7  | Celery с `pickle` | `app/celery_app.py` | CWE-502 | Экспертиза конфигурации | — |
| A7  | `yaml.load` с полным загрузчиком | `app/api/admin.py::import_orders` | CWE-502 | SonarQube | — |
| A8  | Webhook без проверки подписи | `app/api/payments.py::webhook` | CWE-345 | Экспертиза кода, DAST | `test_a8_webhook_requires_signature` |
| A9  | `DEBUG=1`, CORS `*`, bind 0.0.0.0 | `app/config.py`, `wsgi.py` | CWE-489, CWE-942 | SonarQube, ZAP | `test_a9_no_wildcard_cors` |
| A10 | Устаревшие зависимости | `requirements.txt` | CWE-1395 | Dependency-Check, Trivy | — |
| A11 | Секрет платёжки в коде | `app/config.py` | CWE-798 | Gitleaks, SonarQube | — |

Инфраструктурные недостатки перечислены в таблице ниже.

## Инфраструктурные недостатки

| ID | Недостаток | Файл | Кто должен найти |
|----|------------|------|------------------|
| I4 | Базовый образ `python:3.11-slim-bullseye` (старый Debian, тег без digest) | `Dockerfile` | Trivy image, Checkov |
| I5 | Контейнер работает от root, нет `HEALTHCHECK`, `ADD` вместо `COPY` | `Dockerfile` | Checkov (CKV_DOCKER_2, CKV_DOCKER_3, CKV_DOCKER_4), Trivy config |
| I6 | Скачивание ключа Falco без проверки сертификата | `infra/roles/falco/tasks/main.yml` | Checkov (CKV_ANSIBLE_2) |
