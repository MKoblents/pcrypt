# Демонстрация проекта

[Видеодемонстрация (MP4)](../demo/demo.mp4) и [сценарий запуска](../demo/run_demo.sh) находятся в каталоге `demo`. Сценарий работает с собранным `pcrypt` и создаёт файлы во временном каталоге, который удаляется при выходе.

## Запуск автоматического сценария

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
(cd build && ctest --output-on-failure)
sh demo/run_demo.sh ./build/pcrypt
```

## Как читать вывод

| Строка или этап | Что проверяется |
|---|---|
| `CBC round-trip: OK` | Файл после шифрования и расшифрования в AES-256-CBC совпадает с исходным. |
| `CTR round-trip: OK` | Та же проверка для AES-128-CTR. |
| `Authentication: HMAC-SHA256 (metadata not verified by inspect)` | Метаданные прочитаны, но команда `inspect` не проверяет тег. |
| `Incorrect password: rejected without output` | С неверным паролем проверка HMAC завершается ошибкой, выходного файла нет. |
| `Modified ciphertext: rejected without output` | С правильным паролем утилита отвергает файл с изменённым байтом шифртекста. |

Два сообщения `authentication failed` ожидаемы. Строка `Demonstration finished successfully` означает, что все проверки сценария прошли. Для быстрого демонстрационного прогона используется тестовый пароль и 2 000 итераций PBKDF2; при обычном запуске CLI по умолчанию использует 200 000.
