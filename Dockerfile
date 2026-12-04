# Сборка и тестирование проекта в чистом Linux-окружении
FROM maven:3.9.9-eclipse-temurin-17 AS builder
WORKDIR /build

# Копируем pom.xml и предварительно загружаем зависимости
COPY pom.xml .
RUN mvn dependency:go-offline -B

# Копируем исходный код и тесты, запускаем сборку и все тесты JUnit 5
COPY src ./src
RUN mvn clean package

# Финальный образ только для запуска
FROM eclipse-temurin:17-jre-alpine
WORKDIR /app

# Копируем собранный исполняемый JAR из стадии сборки
COPY --from=builder /build/target/filecryptor-1.0.0.jar app.jar

# Используем ENTRYPOINT в exec-форме для поддержки передачи аргументов командной строки
ENTRYPOINT ["java", "-Dfile.encoding=UTF-8", "-jar", "app.jar"]
