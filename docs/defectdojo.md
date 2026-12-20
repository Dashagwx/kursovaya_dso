# DefectDojo: запуск и загрузка отчётов

DefectDojo хранит историю находок между прогонами, поэтому он запускается
не в CI (там всё временное), а постоянно: в учебной работе — локально,
в эксплуатации — на отдельной VM в сегменте администраторов.

## 1. Запуск (нужен Docker Desktop, ~4 ГБ свободной памяти)

```bash
git clone https://github.com/DefectDojo/django-DefectDojo.git
cd django-DefectDojo
docker compose up -d
```

Первый запуск занимает 5–10 минут (миграции базы). Пароль администратора:

```bash
docker compose logs initializer | grep "Admin password:"
```

Интерфейс: http://localhost:8080, логин `admin`.

## 2. Токен API

В DefectDojo: меню пользователя (справа вверху) → **API v2 Key** → скопировать.

```bash
export DD_TOKEN=<скопированный ключ>
```

## 3. Загрузка отчётов

Распаковать артефакты `security-reports-all` двух прогонов в папки
`reports-before` (уязвимая версия) и `reports-after` (исправленная).
В папке репозитория:

```bash
bash scripts/defectdojo_import.sh import   ../reports-before 2026-12-20
bash scripts/defectdojo_import.sh reimport ../reports-after  2026-12-20
```

Первая команда создаёт продукт, engagement и по одному тесту на сканер.
Вторая повторно загружает отчёты в те же тесты: находки, которых больше
нет, DefectDojo помечает как **Mitigated** — из этих дат считается MTTR.

## 4. Что смотреть для курсовой

| Экран DefectDojo | Что показывает |
|---|---|
| Products → Secure Shop API → Metrics | Открытые/закрытые находки по критичности, MTTR |
| Engagement → тесты | Находки каждого сканера, единая нормализация |
| Findings → фильтр Duplicate | Дедупликация повторяющихся находок |
| Finding → Mark as False Positive | Учёт ложных срабатываний (для FPR) |
| Product → SLA | Сроки устранения по критичности |
