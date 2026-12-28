# Состояние
Сборка zanthp.exe: MD5 00c0544bafb2382fd0839651cdc50648
- запуск на Linux: build/host zanthp.exe <папка System игры>
- игре нужен параметр -zanzarah (иначе выходит); загрузчик его передаёт
- пройдены конфиги и создание окна (окно и ввод — заглушки, ничего не рисуется)
- звук Miles, ввод DirectInput и сеть HCNetR заменены заглушками (игра ждёт версию сети 1.0.4)
- читаются все таблицы Data/_fb0x00-06.fbs; начаты заглушки DirectDraw7 и Direct3D7
- отвечаем на EnumDevices, видеопамять и GetCaps; остановка: IDirectDraw7::CreateSurface
- difftest.py после изменений анализа и строковых инструкций НЕ запускался
- сборки под Switch нет

## Дальше
1. Поверхности DirectDraw (CreateSurface, Lock, Blt, Flip), затем настоящая отрисовка через SDL2/OpenGL.
2. Настоящее окно и графика на ПК (SDL2/OpenGL), ввод.
3. Звук, видео; сборка под Switch.
