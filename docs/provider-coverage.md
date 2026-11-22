# Покрытие AI-эндпоинтов

Матрица воспроизводит обмен с локальным синтетическим провайдером. В каждом сценарии проверяются точные байты на стороне провайдера и клиента. Для адреса `ada@lab.test` фиксированный тестовый ключ даёт `~gL7P-l_po_~@~gDO88xZYid~`. История инструмента включает его вызов, аргумент и результат, которые клиент снова отправляет модели.

| Операция каталога | Текст, JSON | Инструменты, JSON | Текст и инструменты, SSE |
|---|---|---|---|
| OpenAI Chat Completions · `openai-chat` | Да | Да | Да |
| OpenAI Responses · `openai-responses` | Да | Да | Да |
| Anthropic Messages · `anthropic-messages` | Да | Да | Да |
| Gemini generateContent · `gemini-generate` | Да | Да | Отдельная операция |
| Gemini streamGenerateContent · `gemini-stream` | Отдельная операция | Отдельная операция | Да |
| Azure OpenAI Chat, путь с deployments · `azure-chat` | Да | Да | Да |
| Azure OpenAI Responses, путь /openai/v1 · `azure-responses` | Да | Да | Да |
| Vertex AI generateContent · `vertex-generate` | Да | Да | Отдельная операция |
| Vertex AI streamGenerateContent · `vertex-stream` | Отдельная операция | Отдельная операция | Да |
| DeepSeek Chat · `deepseek-chat` | Да | Да | Да |
| Mistral Chat · `mistral-chat` | Да | Да | Да |
| xAI Responses · `xai-responses` | Да | Да | Да |
| Пользовательский Responses · `team-custom` | Да | Да | Да |
| Amazon Bedrock Converse · `bedrock-converse` | pass / block | — | — |
| Amazon Bedrock ConverseStream · `bedrock-converse-stream` | pass / block для запроса | — | — |
| Cohere v2 Chat · `cohere-chat` | pass / block | — | — |

В строке OpenAI Responses фикстуры объявляют `web_search`. Локальный имитатор получает маркеры ещё до ответа, включая сценарий с одновременным объявлением `exec_command`. Для Bedrock и Cohere проверяется число отправок. При `pass` исходный запрос приходит ровно один раз, при `block` клиент получает локальный HTTP 422 и обработчик провайдера получает ноль запросов. Эти три маршрута пока не обрабатывают собственный формат сообщений. Покрытие WebSocket требует отдельной приёмки.

**Прогон 22 ноября 2026 года.** Внутрипроцессный тест с детектором гонок прошёл все 50 сценариев по 16 маршрутам. В этой песочнице ядро отклонило создание TCP-сокета с ошибкой EPERM. Для теста настоящего TLS-прокси и сетевой проверки числа отправок зафиксирован SKIP.

**Воспроизведение.** Первый тест сопоставляет публичный URL каждой фикстуры с каталогом и запускает обработчики в одном процессе. Второй пропускает те же тела через настоящий локальный прокси и локальный HTTPS-сервер с временным CA. Для него требуется доступ к loopback. Пропуск с `SKIP` указывает, что сетевой сценарий в данной среде остался непроверенным.

```sh
go test -count=1 -race -v ./internal/guard -run '^TestSyntheticProviderMatrix$'
go test -count=1 -race -v ./internal/guard -run '^Test(SyntheticProviderMatrixNative|UnsupportedNeverReachesUpstream)$'
```

Адреса и тела обмена лежат в [синтетических фикстурах](../testdata/providers). Публичные схемы и границы первой поставки перечислены в [спецификации](superpowers/specs/2026-11-22-ai-endpoints-tools-and-inspector-design.md).
