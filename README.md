# TACNET
📡 TacNet Intel (Tactical Network Intelligence)

![alt text](https://img.shields.io/badge/License-MIT-yellow.svg)


![alt text](https://img.shields.io/badge/node-%3E%3D18.0.0-blue)


![alt text](https://img.shields.io/badge/TypeScript-5.3-blue.svg)

TacNet Intel — это консольный (CLI) инструмент для тактической разведки и сетевой диагностики. Предназначен для специалистов по кибербезопасности, системных администраторов и OSINT-исследователей.

    Status: Operational. Deployment ready.

⚡ Особенности

    OSINT Разведка: Быстрый сбор информации по открытым источникам.

    Сетевая Диагностика: Проверка доступности, DNS-записей и инфраструктуры.

    Интерактивный Интерфейс: Построен на базе @clack/prompts для максимально удобного взаимодействия в терминале.

    Тактический Визуал: Красивые градиенты, таблицы и цветовая индикация (Chalk + Gradient String).

    Modern Tech: Написано на TypeScript с использованием ESM.

🚀 Быстрый старт
Требования

    Node.js (версия 18 и выше)

    npm / yarn

Установка (из исходников)

    Клонируй репозиторий:
    code Bash

    git clone https://github.com/your-username/tacnet-intel.git
    cd tacnet-intel

    Установи зависимости:
    code Bash

    npm install

    Собери проект:
    code Bash

    npm run build

🛠 Использование

После сборки ты можешь запустить инструмент напрямую:
code Bash

# Использование через бинарник (если установлен глобально)
tacnet

# Или через npm скрипт
npm start

Доступные команды (в интерфейсе):

    DNS Lookup — получение всех записей домена (A, MX, TXT, и др.).

    Port Scanner — проверка открытых портов.

    WHOIS — получение данных о регистрации.

    Network Intel — общая диагностика узла.

📦 Разработка

Проект использует tsup для быстрой сборки и tsx для запуска в режиме разработки.

    Запуск в dev-режиме: npm run start

    Сборка: npm run build (результат в папке dist/)

🛠 Стек технологий

    Runtime: Node.js (ESM)

    Language: TypeScript

    UI/UX:

        @clack/prompts — интерактивные меню и формы.

        chalk & gradient-string — стилизация вывода.

        cli-table3 — построение таблиц с результатами.

    Bundler: tsup

🛡 Дисклеймер

Инструмент создан исключительно для образовательных целей и легального аудита безопасности. Автор не несет ответственности за любое незаконное использование данного софта.
📄 Лицензия

Проект распространяется под лицензией MIT. Подробности в файле LICENSE.
