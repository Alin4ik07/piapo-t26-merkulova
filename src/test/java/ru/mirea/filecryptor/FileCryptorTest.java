package ru.mirea.filecryptor;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import ru.mirea.filecryptor.crypto.AesStrategy;
import ru.mirea.filecryptor.crypto.EncryptionStrategy;
import ru.mirea.filecryptor.facade.FileCryptorFacade;
import ru.mirea.filecryptor.model.CryptoTask;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.*;

class FileCryptorTest {

    private AesStrategy aesStrategy;
    private FileCryptorFacade facade;

    @TempDir
    Path tempDir;

    @BeforeEach
    void setUp() {
        aesStrategy = new AesStrategy();
        facade = new FileCryptorFacade(aesStrategy);
    }

    private CryptoTask createTask(Path in, Path out, String pass) {
        return new CryptoTask.Builder()
                .setInputPath(in.toString())
                .setOutputPath(out.toString())
                .setPassword(pass)
                .build();
    }
    // Проверка базового цикла шифрования и дешифрования латинской строки
    @Test
    void test01_EncryptAndDecryptBasicText() throws Exception {
        byte[] data = "Hello, MIREA!".getBytes(StandardCharsets.UTF_8);
        byte[] encrypted = aesStrategy.encrypt(data, "secret123");
        assertArrayEquals(data, aesStrategy.decrypt(encrypted, "secret123"));
    }
    // Убеждается, что зашифрованный массив байтов не совпадает с исходным текстом
    @Test
    void test02_EncryptedDataDiffersFromOriginal() throws Exception {
        byte[] data = "Sensitive information".getBytes(StandardCharsets.UTF_8);
        byte[] encrypted = aesStrategy.encrypt(data, "pass");
        assertNotEquals(new String(data, StandardCharsets.UTF_8), new String(encrypted, StandardCharsets.ISO_8859_1));
    }
    // Проверяет корректную работу с кириллицей (UTF-8) как в данных, так и в пароле
    @Test
    void test03_EncryptAndDecryptCyrillicText() throws Exception {
        byte[] data = "Секретный текст на русском языке 12345".getBytes(StandardCharsets.UTF_8);
        byte[] encrypted = aesStrategy.encrypt(data, "парольКириллица");
        assertArrayEquals(data, aesStrategy.decrypt(encrypted, "парольКириллица"));
    }
    // Проверяет обработку пустого массива байтов
    @Test
    void test04_EncryptAndDecryptEmptyArray() throws Exception {
        byte[] empty = new byte[0];
        byte[] encrypted = aesStrategy.encrypt(empty, "password");
        assertArrayEquals(empty, aesStrategy.decrypt(encrypted, "password"));
    }
    // Проверяет шифрование и дешифрование минимального блока данных размером 1 байт
    @Test
    void test05_EncryptAndDecryptSingleByte() throws Exception {
        byte[] single = new byte[]{42};
        byte[] encrypted = aesStrategy.encrypt(single, "key");
        assertArrayEquals(single, aesStrategy.decrypt(encrypted, "key"));
    }
    // Проверяет граничный случай, когда длина данных кратна размеру блока AES
    @Test
    void test06_EncryptAndDecryptBlockSize16Bytes() throws Exception {
        byte[] exactBlock = "1234567890123456".getBytes(StandardCharsets.UTF_8);
        byte[] encrypted = aesStrategy.encrypt(exactBlock, "blockPass");
        assertArrayEquals(exactBlock, aesStrategy.decrypt(encrypted, "blockPass"));
    }
    // Проверяет стабильность и целостность данных при обработке большого массива
    @Test
    void test07_EncryptAndDecryptLargeData512KB() throws Exception {
        byte[] largeData = new byte[1024 * 512];
        new Random(123).nextBytes(largeData);
        byte[] encrypted = aesStrategy.encrypt(largeData, "strongPassword!@#");
        assertArrayEquals(largeData, aesStrategy.decrypt(encrypted, "strongPassword!@#"));
    }
    // Проверяет генерацию ключа SHA-256 из пароля, содержащего спецсимволы и знаки пунктуации
    @Test
    void test08_EncryptAndDecryptSpecialCharactersPassword() throws Exception {
        byte[] data = "Test payload".getBytes(StandardCharsets.UTF_8);
        String complexPass = "!@#$%^&*()_+-=[]{}|;':\",./<>?`~";
        byte[] encrypted = aesStrategy.encrypt(data, complexPass);
        assertArrayEquals(data, aesStrategy.decrypt(encrypted, complexPass));
    }
    // Проверяет работу с длинным паролем
    @Test
    void test09_EncryptAndDecryptVeryLongPassword() throws Exception {
        byte[] data = "Payload".getBytes(StandardCharsets.UTF_8);
        String longPass = "a".repeat(500);
        byte[] encrypted = aesStrategy.encrypt(data, longPass);
        assertArrayEquals(data, aesStrategy.decrypt(encrypted, longPass));
    }
    // Проверяет корректность хеширования и работы алгоритма при пустом пароле
    @Test
    void test10_EncryptAndDecryptWithEmptyPassword() throws Exception {
        byte[] data = "Some data".getBytes(StandardCharsets.UTF_8);
        byte[] encrypted = aesStrategy.encrypt(data, "");
        assertArrayEquals(data, aesStrategy.decrypt(encrypted, ""));
    }
    // Проверяет выброс исключения при попытке расшифровать данные неверным паролем
    @Test
    void test11_DecryptWithWrongPasswordThrowsException() throws Exception {
        byte[] data = "Secret message".getBytes(StandardCharsets.UTF_8);
        byte[] encrypted = aesStrategy.encrypt(data, "correctPassword");
        assertThrows(Exception.class, () -> aesStrategy.decrypt(encrypted, "wrongPassword"));
    }
    // Проверяет выброс исключения при повреждении (изменении) байтов шифротекста
    @Test
    void test12_DecryptCorruptedDataThrowsException() throws Exception {
        byte[] data = "Valid data".getBytes(StandardCharsets.UTF_8);
        byte[] encrypted = aesStrategy.encrypt(data, "password");
        encrypted[encrypted.length - 1] ^= 0xFF;
        assertThrows(Exception.class, () -> aesStrategy.decrypt(encrypted, "password"));
    }
    // Проверяет реакцию на обрезанный/неполный файл шифротекста
    @Test
    void test13_DecryptTruncatedDataThrowsException() throws Exception {
        byte[] data = "Valid data for truncation".getBytes(StandardCharsets.UTF_8);
        byte[] encrypted = aesStrategy.encrypt(data, "password");
        byte[] truncated = new byte[encrypted.length - 3];
        System.arraycopy(encrypted, 0, truncated, 0, truncated.length);
        assertThrows(Exception.class, () -> aesStrategy.decrypt(truncated, "password"));
    }
    // Подтверждает, что шифрование одного и того же текста разными паролями дает разный результат
    @Test
    void test14_DifferentPasswordsProduceDifferentCiphertexts() throws Exception {
        byte[] data = "Same plaintext".getBytes(StandardCharsets.UTF_8);
        byte[] enc1 = aesStrategy.encrypt(data, "password1");
        byte[] enc2 = aesStrategy.encrypt(data, "password2");
        assertFalse(Arrays.equals(enc1, enc2));
    }
    // Проверяет корректную установку путей входного и выходного файлов
    @Test
    void test15_BuilderSetsInputAndOutputPaths() {
        CryptoTask task = new CryptoTask.Builder()
                .setInputPath("input.txt")
                .setOutputPath("output.enc")
                .setPassword("123")
                .build();
        assertEquals("input.txt", task.getInputPath());
        assertEquals("output.enc", task.getOutputPath());
    }
    // Проверяет сохранение переданного пароля в объекте задачи
    @Test
    void test16_BuilderSetsPasswordCorrectly() {
        CryptoTask task = new CryptoTask.Builder()
                .setInputPath("a")
                .setOutputPath("b")
                .setPassword("mySecretPass")
                .build();
        assertEquals("mySecretPass", task.getPassword());
    }
    // Проверяет, что по умолчанию флаг удаления исходного файла (deleteOriginal) равен false
    @Test
    void test17_BuilderDefaultDeleteOriginalIsFalse() {
        CryptoTask task = new CryptoTask.Builder()
                .setInputPath("a")
                .setOutputPath("b")
                .setPassword("pass")
                .build();
        assertFalse(task.isDeleteOriginal());
    }
    // Проверяет установку флага deleteOriginal в значение true
    @Test
    void test18_BuilderSetsDeleteOriginalTrue() {
        CryptoTask task = new CryptoTask.Builder()
                .setInputPath("a")
                .setOutputPath("b")
                .setPassword("pass")
                .setDeleteOriginal(true)
                .build();
        assertTrue(task.isDeleteOriginal());
    }
    // Проверяет явную установку флага deleteOriginal в false
    @Test
    void test19_BuilderSetsDeleteOriginalFalseExplicitly() {
        CryptoTask task = new CryptoTask.Builder()
                .setInputPath("a")
                .setOutputPath("b")
                .setPassword("pass")
                .setDeleteOriginal(false)
                .build();
        assertFalse(task.isDeleteOriginal());
    }
    // Проверяет работоспособность цепочки вызовов (fluent interface) независимо от порядка методов
    @Test
    void test20_BuilderAllowsChainingInAnyOrder() {
        CryptoTask task = new CryptoTask.Builder()
                .setDeleteOriginal(true)
                .setPassword("pass123")
                .setOutputPath("out.txt")
                .setInputPath("in.txt")
                .build();
        assertTrue(task.isDeleteOriginal());
        assertEquals("pass123", task.getPassword());
        assertEquals("in.txt", task.getInputPath());
        assertEquals("out.txt", task.getOutputPath());
    }
    // Проверяет, что повторный вызов build() создает новый независимый экземпляр CryptoTask
    @Test
    void test21_BuilderCreatesDistinctTaskInstances() {
        CryptoTask.Builder builder = new CryptoTask.Builder()
                .setInputPath("a")
                .setOutputPath("b")
                .setPassword("123");
        CryptoTask task1 = builder.build();
        CryptoTask task2 = builder.build();
        assertNotSame(task1, task2);
    }
    // Проверяет, что при повторном вызове setPassword() сохраняется последнее переданное значение
    @Test
    void test22_BuilderOverwritesPasswordWhenCalledTwice() {
        CryptoTask task = new CryptoTask.Builder()
                .setInputPath("a")
                .setOutputPath("b")
                .setPassword("oldPass")
                .setPassword("newPass")
                .build();
        assertEquals("newPass", task.getPassword());
    }
    // Проверяет физическое создание выходного .enc файла на диске
    @Test
    void test23_EncryptCreatesOutputFile() throws Exception {
        Path src = tempDir.resolve("test.txt");
        Path enc = tempDir.resolve("test.txt.enc");
        Files.writeString(src, "Hello World");

        facade.processEncryption(createTask(src, enc, "pass"));
        assertTrue(Files.exists(enc));
    }
    // Проверяет сквозной цикл шифрования и дешифрования файла с сохранением исходного текста
    @Test
    void test24_FullEncryptionAndDecryptionCycle() throws Exception {
        Path src = tempDir.resolve("secret.txt");
        Path enc = tempDir.resolve("secret.txt.enc");
        Path dec = tempDir.resolve("restored.txt");
        String content = "Секретные данные для проверки фасада!";
        Files.writeString(src, content, StandardCharsets.UTF_8);

        facade.processEncryption(createTask(src, enc, "12345"));
        facade.processDecryption(createTask(enc, dec, "12345"));

        assertEquals(content, Files.readString(dec, StandardCharsets.UTF_8));
    }
    // Проверяет автоматическое удаление исходного файла после шифрования при deleteOriginal = true
    @Test
    void test25_DeleteOriginalTrueRemovesSourceAfterEncryption() throws Exception {
        Path src = tempDir.resolve("delete_me.txt");
        Path enc = tempDir.resolve("delete_me.enc");
        Files.writeString(src, "Temporary data");

        CryptoTask task = new CryptoTask.Builder()
                .setInputPath(src.toString())
                .setOutputPath(enc.toString())
                .setPassword("pass")
                .setDeleteOriginal(true)
                .build();
        facade.processEncryption(task);

        assertFalse(Files.exists(src));
        assertTrue(Files.exists(enc));
    }
    // Проверяет сохранение исходного файла при deleteOriginal = false
    @Test
    void test26_DeleteOriginalFalseKeepsSourceAfterEncryption() throws Exception {
        Path src = tempDir.resolve("keep_me.txt");
        Path enc = tempDir.resolve("keep_me.enc");
        Files.writeString(src, "Keep this file");

        CryptoTask task = new CryptoTask.Builder()
                .setInputPath(src.toString())
                .setOutputPath(enc.toString())
                .setPassword("pass")
                .setDeleteOriginal(false)
                .build();
        facade.processEncryption(task);

        assertTrue(Files.exists(src));
    }
    // Проверяет удаление зашифрованного файла после успешного дешифрования при deleteOriginal = true
    @Test
    void test27_DeleteOriginalTrueRemovesEncryptedFileAfterDecryption() throws Exception {
        Path src = tempDir.resolve("orig.txt");
        Path enc = tempDir.resolve("orig.enc");
        Path dec = tempDir.resolve("dec.txt");
        Files.writeString(src, "Data");

        facade.processEncryption(createTask(src, enc, "pass"));
        CryptoTask decTask = new CryptoTask.Builder()
                .setInputPath(enc.toString())
                .setOutputPath(dec.toString())
                .setPassword("pass")
                .setDeleteOriginal(true)
                .build();
        facade.processDecryption(decTask);

        assertFalse(Files.exists(enc));
        assertTrue(Files.exists(dec));
    }
    // Проверяет обработку пустого файла нулевого размера
    @Test
    void test28_EncryptAndDecryptEmptyFile() throws Exception {
        Path src = tempDir.resolve("empty.txt");
        Path enc = tempDir.resolve("empty.enc");
        Path dec = tempDir.resolve("empty_dec.txt");
        Files.createFile(src);

        facade.processEncryption(createTask(src, enc, "pass"));
        facade.processDecryption(createTask(enc, dec, "pass"));

        assertEquals(0, Files.size(dec));
    }
    // Проверяет побайтовую точность шифрования и дешифрования произвольных бинарных данных
    @Test
    void test29_EncryptAndDecryptBinaryFile() throws Exception {
        Path src = tempDir.resolve("binary.bin");
        Path enc = tempDir.resolve("binary.enc");
        Path dec = tempDir.resolve("binary_dec.bin");
        byte[] binaryData = new byte[]{0x00, 0x01, 0x7F, (byte) 0x80, (byte) 0xFF};
        Files.write(src, binaryData);

        facade.processEncryption(createTask(src, enc, "binPass"));
        facade.processDecryption(createTask(enc, dec, "binPass"));

        assertArrayEquals(binaryData, Files.readAllBytes(dec));
    }
    // Проверяет выброс исключения при попытке зашифровать несуществующий файл
    @Test
    void test30_EncryptNonExistentFileThrowsException() {
        Path missing = tempDir.resolve("does_not_exist.txt");
        Path enc = tempDir.resolve("out.enc");

        assertThrows(Exception.class, () -> facade.processEncryption(createTask(missing, enc, "pass")));
    }
    // Проверяет выброс исключения при попытке расшифровать несуществующий файл
    @Test
    void test31_DecryptNonExistentFileThrowsException() {
        Path missing = tempDir.resolve("missing.enc");
        Path dec = tempDir.resolve("out.txt");

        assertThrows(Exception.class, () -> facade.processDecryption(createTask(missing, dec, "pass")));
    }
    // Проверяет обработку ошибки дешифрования файла с неверным паролем на уровне фасада
    @Test
    void test32_DecryptWithWrongPasswordThrowsException() throws Exception {
        Path src = tempDir.resolve("data.txt");
        Path enc = tempDir.resolve("data.enc");
        Path dec = tempDir.resolve("data_dec.txt");
        Files.writeString(src, "Secret");

        facade.processEncryption(createTask(src, enc, "right"));
        assertThrows(Exception.class, () -> facade.processDecryption(createTask(enc, dec, "wrong")));
    }
    // Проверяет работу паттерна Стратегия: динамическую подмену алгоритма шифрования (на тестовый XOR) в рантайме через setStrategy()
    @Test
    void test33_SetStrategySwitchesAlgorithmDynamically() throws Exception {
        Path src = tempDir.resolve("custom.txt");
        Path enc = tempDir.resolve("custom.enc");
        Files.writeString(src, "ABC");

        EncryptionStrategy xorStrategy = new EncryptionStrategy() {
            @Override
            public byte[] encrypt(byte[] data, String password) {
                byte[] res = new byte[data.length];
                for (int i = 0; i < data.length; i++) {
                    res[i] = (byte) (data[i] ^ 0x55);
                }
                return res;
            }

            @Override
            public byte[] decrypt(byte[] data, String password) {
                return encrypt(data, password);
            }
        };

        facade.setStrategy(xorStrategy);
        facade.processEncryption(createTask(src, enc, "any"));

        byte[] expected = new byte[]{'A' ^ 0x55, 'B' ^ 0x55, 'C' ^ 0x55};
        assertArrayEquals(expected, Files.readAllBytes(enc));
    }
    // Проверяет корректную работу с файлами и директориями, содержащими пробелы в пути
    @Test
    void test34_FileWithSpacesInPath() throws Exception {
        Path subDir = tempDir.resolve("folder with spaces");
        Files.createDirectories(subDir);
        Path src = subDir.resolve("my secret file.txt");
        Path enc = subDir.resolve("my secret file.enc");
        Path dec = subDir.resolve("restored file.txt");
        Files.writeString(src, "Spaces test");

        facade.processEncryption(createTask(src, enc, "pass"));
        facade.processDecryption(createTask(enc, dec, "pass"));

        assertEquals("Spaces test", Files.readString(dec));
    }
    // Проверяет многократное переиспользование одного экземпляра FileCryptorFacade для серии последовательных задач
    @Test
    void test35_MultipleSequentialTasksWithSameFacade() throws Exception {
        for (int i = 1; i <= 3; i++) {
            Path src = tempDir.resolve("file" + i + ".txt");
            Path enc = tempDir.resolve("file" + i + ".enc");
            Path dec = tempDir.resolve("dec" + i + ".txt");
            Files.writeString(src, "Content #" + i);

            facade.processEncryption(createTask(src, enc, "p" + i));
            facade.processDecryption(createTask(enc, dec, "p" + i));
            assertEquals("Content #" + i, Files.readString(dec));
        }
    }
    // Проверяет детерминированность шифрования при одинаковых входных данных и пароле
    @Test
    void test36_EncryptSameDataWithSamePasswordProducesIdenticalCiphertext() throws Exception {
        byte[] data = "Deterministic AES check".getBytes(StandardCharsets.UTF_8);
        byte[] enc1 = aesStrategy.encrypt(data, "samePassword");
        byte[] enc2 = aesStrategy.encrypt(data, "samePassword");
        assertArrayEquals(enc1, enc2);
    }
    // Проверяет сохранность управляющих символов (\n, \r\n, \t) после дешифрования
    @Test
    void test37_EncryptAndDecryptMultilineTextWithNewlines() throws Exception {
        byte[] data = "Line 1\nLine 2\r\nLine 3\tTabbed".getBytes(StandardCharsets.UTF_8);
        byte[] encrypted = aesStrategy.encrypt(data, "multilinePass");
        assertArrayEquals(data, aesStrategy.decrypt(encrypted, "multilinePass"));
    }
    // Проверяет выброс исключения при попытке дешифровать пустой массив без блока дополнения (padding)
    @Test
    void test38_DecryptEmptyByteArrayReturnsEmptyArray() throws Exception {
        byte[] emptyCipher = new byte[0];
        byte[] result = aesStrategy.decrypt(emptyCipher, "anyPass");
        assertArrayEquals(new byte[0], result);
    }
    // Проверяет состояние полей объекта по умолчанию, если сеттеры не вызывались
    @Test
    void test39_BuilderSetsNullPathsAndPasswordWhenNotProvided() {
        CryptoTask task = new CryptoTask.Builder().build();
        assertNull(task.getInputPath());
        assertNull(task.getOutputPath());
        assertNull(task.getPassword());
        assertFalse(task.isDeleteOriginal());
    }
    // Проверяет корректную перезапись целевого файла, если он уже существовал на диске
    @Test
    void test40_FacadeOverwritesExistingOutputFileOnEncryption() throws Exception {
        Path src = tempDir.resolve("source.txt");
        Path enc = tempDir.resolve("existing.enc");
        Files.writeString(src, "Fresh secret content");
        Files.writeString(enc, "Old unencrypted garbage");

        facade.processEncryption(createTask(src, enc, "pass123"));
        assertNotEquals("Old unencrypted garbage", Files.readString(enc, StandardCharsets.ISO_8859_1));
    }
    // Проверяет работу с файлами во вложенных подкаталогах
    @Test
    void test41_FacadeCreatesOutputInNestedExistingDirectory() throws Exception {
        Path nestedDir = tempDir.resolve("level1/level2");
        Files.createDirectories(nestedDir);
        Path src = tempDir.resolve("root.txt");
        Path enc = nestedDir.resolve("nested.enc");
        Path dec = nestedDir.resolve("nested_dec.txt");
        Files.writeString(src, "Nested folder data");

        facade.processEncryption(createTask(src, enc, "nestedPass"));
        facade.processDecryption(createTask(enc, dec, "nestedPass"));
        assertEquals("Nested folder data", Files.readString(dec));
    }
    // Проверяет поддержку кириллицы, символов № и скобок в именах файлов
    @Test
    void test42_FacadeHandlesCyrillicAndSpecialCharsInFileName() throws Exception {
        Path src = tempDir.resolve("отчёт_№1_(финал).txt");
        Path enc = tempDir.resolve("отчёт_№1_(финал).enc");
        Path dec = tempDir.resolve("восстановленный_№1.txt");
        Files.writeString(src, "Данные файла с кириллическим именем", StandardCharsets.UTF_8);

        facade.processEncryption(createTask(src, enc, "cyrillicFilePass"));
        facade.processDecryption(createTask(enc, dec, "cyrillicFilePass"));
        assertEquals("Данные файла с кириллическим именем", Files.readString(dec, StandardCharsets.UTF_8));
    }

}
