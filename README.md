# zanzarah_nx
Экспериментальный порт ZanZarah на Nintendo Switch методом статической рекомпиляции.
Игра пока НЕ запускается. Файлов игры здесь нет и быть не должно.

## Запуск анализа
    pip install pefile capstone
    python tools/analyze.py /путь/к/zanthp.exe build

## Транслятор (v1) и проверка
    pip install unicorn
    python tools/translate.py /путь/к/zanthp.exe build/functions.json generated
    python tools/difftest.py /путь/к/zanthp.exe build/functions.json   # Linux, нужен g++
