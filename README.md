# ETS2 Convoy Traffic Fix

[English](#english) | [Русский](#русский)

---

## English

A lightweight native plugin (`convoy_traffic_fix.dll`) for **Euro Truck Simulator 2 `1.62.3.3` (64-bit, Windows)** that fixes the most common AI traffic rubber-banding and teleportation bugs in Convoy multiplayer.

### What it fixes

- **Forward jumps & reverse pull-backs on ownership handoff** — stops AI cars from suddenly shooting forward and rubber-banding backwards for ~2 seconds whenever traffic control transfers between players.
- **Backward teleports when taking over AI cars** — stops cars from snapping dozens of meters backwards when your client takes control of a nearby vehicle.
- **Map-falls & ghost-car collisions** — when a frozen or newly streamed-in remote AI car returns to the road, the plugin waits until the spot is clear before re-enabling its collision, preventing cars from launching into each other or falling under the map.
- **In-game toggle (`Ctrl + F9`)** — instantly turn all fixes OFF (vanilla behavior) or ON while playing, without restarting the game or leaving the Convoy (only triggers when ETS2 is the active window):
  - **OFF (vanilla)**: two low beeps
  - **ON (fixes active)**: two high beeps
- **Safe across game updates** — checks the exact `eurotrucks2.exe` build before applying any patches. If ETS2 updates to a newer version, the plugin disables itself automatically and will not crash or affect the game.

### Installation

> **Important:** For best results, **all players in the Convoy (including the host)** should install the plugin.

1. Download `convoy_traffic_fix-*.zip` from the [Releases](../../releases) page and extract `convoy_traffic_fix.dll`.
2. Open your ETS2 folder:
   `...\Euro Truck Simulator 2\bin\win_x64\`
3. Create a `plugins` folder there (if it doesn't exist yet) and copy `convoy_traffic_fix.dll` into it:
   `...\Euro Truck Simulator 2\bin\win_x64\plugins\convoy_traffic_fix.dll`
4. Launch ETS2 and click **OK** on the standard SDK plugin prompt.
5. Verify it loaded by checking `convoy_traffic_fix.log` created next to the DLL — it should say:
   `all 8 hooks installed cleanly (...)`

### Supported game version

- **Euro Truck Simulator 2 `1.62.3.3` (Windows x64)**

### Building from source

Requires Visual Studio with the **Desktop development with C++** (x64) workload:

```bat
build.bat
```

The standalone DLL (statically linked, no extra runtimes required) will be built to `build\convoy_traffic_fix.dll`.

---

## Русский

Лёгкий нативный плагин (`convoy_traffic_fix.dll`) для **Euro Truck Simulator 2 `1.62.3.3` (64-bit, Windows)**, исправляющий основные баги с рывками, телепортами и провалами AI-трафика в режиме Конвоя.

### Что исправляет мод

- **Рывки вперёд и откаты назад при передаче трафика** — убирает резкие скачки машин вперёд с последующим ~2-секундным откатом назад, когда управление трафиком переходит от одного игрока к другому.
- **Телепорты назад при приёме трафика** — убирает резкий откат машин на десятки метров назад в момент, когда ваш клиент берёт управление ближайшим ботом на себя.
- **Провалы под карту и взрывные столкновения** — когда зависшая (после фриза игрока) или только что прогрузившаяся машина возвращается на дорогу, плагин проверяет, свободно ли место, и только потом включает ей коллизию.
- **Горячая клавиша в игре (`Ctrl + F9`)** — позволяет мгновенно выключить/включить все фиксы прямо во время заезда, без перезахода в игру и Конвой (срабатывает только когда окно ETS2 в фокусе):
  - **Выкл (ванильный режим)**: два низких звуковых сигнала
  - **Вкл (фиксы активны)**: два высоких звуковых сигнала
- **Безопасность при обновлениях игры** — при запуске плагин сверяет точную сборку `eurotrucks2.exe`. Если игра обновится, плагин сам безопасно отключится и никак не сломает запуск или игровой процесс.

### Установка

> **Важно:** плагин рекомендуется поставить **всем участникам Конвоя, включая хоста**.

1. Скачайте `convoy_traffic_fix-*.zip` со страницы [Releases](../../releases) и распакуйте `convoy_traffic_fix.dll`.
2. Откройте папку с игрой:
   `...\Euro Truck Simulator 2\bin\win_x64\`
3. Создайте папку `plugins` (если её ещё нет) и скопируйте туда `convoy_traffic_fix.dll`:
   `...\Euro Truck Simulator 2\bin\win_x64\plugins\convoy_traffic_fix.dll`
4. Запустите ETS2 и нажмите **OK** в стандартном предупреждении об использовании SDK-плагинов.
5. Убедитесь, что рядом с DLL появился файл `convoy_traffic_fix.log` со строкой:
   `all 8 hooks installed cleanly (...)`

### Поддерживаемая версия игры

- **Euro Truck Simulator 2 `1.62.3.3` (Windows x64)**

### Сборка из исходников

Требуется Visual Studio с компонентом **C++ x64 (MSVC)**. Запустите:

```bat
build.bat
```

Готовая DLL (со статической линковкой, без внешних зависимостей) появится в `build\convoy_traffic_fix.dll`.
