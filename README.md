# zanzarah_nx
Экспериментальный порт ZanZarah на Nintendo Switch методом статической рекомпиляции.
Игра пока НЕ запускается. Файлов игры здесь нет и быть не должно.

## Запуск анализа
    pip install pefile capstone
    python tools/analyze.py /путь/к/zanthp.exe build

## Транслятор и проверка
    pip install unicorn
    python tools/translate.py /путь/к/zanthp.exe build/functions.json generated
    python tools/difftest.py /путь/к/zanthp.exe build/functions.json   # Linux, нужен g++
    python tools/isatest.py                              # проверка отдельных инструкций
    # сравнение долгое, можно по частям: PART=0 PARTS=12 python tools/difftest.py ...
    python tools/strtest.py                              # строковые инструкции и fs:
    python tools/fputest.py                              # вычисления x87

## Запуск на ПК (Linux)
    tools/run.sh /путь/к/zanthp.exe            # анализ, перевод, сборка, запуск
    tools/discover.sh /путь/к/zanthp.exe 5     # дописывает пропущенные точки входа в host/entries.txt
