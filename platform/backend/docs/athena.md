# Athena

Athena uses the configured AthenaSec Ollama endpoint and model. It accepts an authenticated browser question, retrieves a bounded projection of authorized operational records and asks the model to explain those records. It does not run an investigation graph for each chat turn. The console shows the model response alongside the independently retrieved references.

## API and persistence

- `GET /api/v1/athena/conversations` lists the current account’s conversations.
- `POST /api/v1/athena/conversations` creates a conversation. The optional body field is `title`.
- `GET /api/v1/athena/conversations/{id}` returns its transcript.
- `PUT /api/v1/athena/conversations/{id}` renames it using `title`.
- `DELETE /api/v1/athena/conversations/{id}` deletes its transcript.
- `POST /api/v1/athena/conversations/{id}/messages` sends `text` and returns the revised transcript on completion.
- `POST /api/v1/athena/conversations/{id}/messages/stream` sends the same `text` and returns newline-delimited JSON. Each `preview` replaces the text shown during generation. A `complete` frame contains the saved pair, conversation ID, title, timestamp, and version. An `error` frame contains a status and a user-facing message.

All routes require a browser session. Writes require the existing CSRF header. Access is scoped to the owner, role and current operational read permission. A permission change hides earlier conversations for the former scope. Deleting an account cascades to its conversations. Revision `0014` creates an additive PostgreSQL table. Completed turns write the question and reply together and use a version check to reject conflicting submissions. Deleting a conversation removes its messages. Retain this table across application rollbacks.

## Operational data and boundaries

Retrieval uses a fixed set of existing authenticated GET routes for cases, alerts, incident evidence summaries, approvals, response outcomes, policy, dashboard counts and service status. Athena forwards the caller’s browser session internally so those routes enforce their normal authorization. Record IDs recognized in the question may select a specific existing record. Athena projects selected fields, limits the number of records, and excludes raw logs, raw integration responses, account records, credentials and general server configuration.

Retrieved content and model text are untrusted. The model has no tools and cannot select arbitrary routes, approve actions, dispatch a responder or run commands. The UI escapes text and renders a limited Markdown subset. Technical evidence comes from the server’s projection. A model assessment and the underlying operational records should be read together. Aggregates are limited to the counts that the existing dashboard actually exposes.

## Limits and failure behavior

Each account scope can hold 50 conversations with up to 100 messages each. The model receives at most six recent messages and four bounded operational sources per turn. Streaming and complete-answer requests share two generation slots per API process. The model and retrieval deadline is 45 seconds. The console aborts its connection when the user cancels a response. The backend closes the upstream generator on a disconnect and saves only complete turns. A failed or cancelled generation leaves the prior transcript available.

Previews use a sanitized, bounded copy of the accumulated model output. The backend rechecks access while streaming and again before it saves the response. The version check handles simultaneous updates to the same conversation. If the connection closes after PostgreSQL commits a complete turn, reload the conversation to see the saved result.

The assistant reuses `OLLAMA_BASE_URL` and `OLLAMA_MODEL`. Use an installed local model. Missing model or database services produce an unavailable state in the browser.
