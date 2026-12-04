# piapo-t26-merkulova

# FileCryptor — Система локального шифрования файлов

Кроссплатформенная утилита на Java 17+ для шифрования и дешифрования локальных файлов с использованием алгоритма **AES-256** и паттернов проектирования GoF (**Builder**, **Facade**, **Strategy**).

## Структура проекта
* `src/main/java/ru/mirea/filecryptor/` — исходный код приложения:
  * `crypto/EncryptionStrategy.java` и `crypto/AesStrategy.java` — поведенческий паттерн **Стратегия (Strategy)**;
  * `model/CryptoTask.java` — порождающий паттерн **Строитель (Builder)**;
  * `facade/FileCryptorFacade.java` — структурный паттерн **Фасад (Facade)**;
  * `Main.java` — точка входа в приложение.
* `src/main/resources/logback.xml` — конфигурация системы логирования **Logback**.
* `src/test/java/ru/mirea/filecryptor/FileCryptorTest.java` — набор из 42 модульных тестов JUnit 5.
* `pom.xml` — конфигурация системы сборки **Apache Maven**.
* `Dockerfile` и `.dockerignore` — конфигурация многостадийной сборки и запуска в контейнере **Docker**.

## Требования для сборки
* **Локально:** JDK 17 или выше, Apache Maven 3.8+
* **В контейнере:** Docker Engine / Docker Desktop

## Инструкция по локальной сборке и запуску (Maven)

1. **Сборка проекта и запуск модульных тестов (42 теста):**
   ```bash
   mvn clean package
   ```
   После успешной сборки автономный исполняемый файл появится по пути `target/filecryptor-1.0.0.jar`.

2. **Запуск скомпилированного приложения:**
   ```bash
   java -Dfile.encoding=UTF-8 -jar target/filecryptor-1.0.0.jar
   ```

## Инструкция по сборке и запуску в Docker

Проект использует многостадийную сборку (`multi-stage build`): на первом этапе в Linux-контейнере выполняется загрузка зависимостей, компиляция и прогон всех 42 тестов JUnit 5, а на втором этапе формируется лёгкий образ только с JRE 17 для запуска приложения.

1. **Сборка Docker-образа (с автоматическим прогоном тестов):**
   ```bash
   docker build -t filecryptor:1.0.0 .
   ```

2. **Запуск контейнера:**
   ```bash
   docker run --rm filecryptor:1.0.0
   ```
   Для передачи аргументов командной строки приложению укажите их после имени образа:
   ```bash
   docker run --rm filecryptor:1.0.0 <аргументы>
   ```

3. **Запуск только модульных тестов внутри контейнера:**
   ```bash
   docker build --target builder -t filecryptor-test .
   docker run --rm filecryptor-test mvn test
   ```

## Использованные зависимости и плагины
1. **SLF4J / Logback (`ch.qos.logback:logback-classic`)** — библиотека логирования хода выполнения операций шифрования и дешифрования.
2. **JUnit Jupiter (`org.junit.jupiter:junit-jupiter:5.10.2`)** — фреймворк модульного тестирования для автоматической проверки криптографических операций, строителя задач и фасада.
3. **Maven Surefire Plugin (`3.2.5`)** — плагин автоматического запуска тестов на фазе `test`.
4. **Maven Shade Plugin** — плагин упаковки проекта и всех его зависимостей в единый исполняемый uber-JAR.
