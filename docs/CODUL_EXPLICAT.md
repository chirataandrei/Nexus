# Codul explicat, fișier cu fișier

Nexus Gateway stă între agenții AI și serviciile pe care le folosesc (OpenAI, Anthropic, tool-uri interne). Agentul primește un **token temporar**. Cheia API reală rămâne la gateway, care verifică fiecare cerere, o scrie într-un registru și abia apoi o trimite mai departe.

**Cum citești documentul:** începe cu [drumul unei cereri](#drumul-unei-cereri). După el, fiecare fișier are un loc clar. Dacă vrei să schimbi ceva anume, sari la [unde modific](#unde-modific-dacă-vreau-să).

## Cuprins

- [Harta proiectului](#harta-proiectului)
- [Drumul unei cereri](#drumul-unei-cereri)
- [Programele: `cmd/`](#programele-cmd)
- [Codul principal: `internal/`](#codul-principal-internal)
- [Clientul Go: `sdk/`](#clientul-go-sdk)
- [Testele: `tests/`](#testele-tests)
- [Configurare, date și scripturi](#configurare-date-și-scripturi)
- [Unde modific dacă vreau să…](#unde-modific-dacă-vreau-să)
- [Dicționar](#dicționar)

## Harta proiectului

| Director | Ce conține |
|---|---|
| `cmd/` | Programele pe care le poți porni. Fiecare subdirector e un program. |
| `internal/` | Codul principal, împărțit pe responsabilități. Go nu lasă alte proiecte să îl importe. |
| `sdk/` | Clientul Go pentru agenți. E modul separat, ca să poată fi descărcat singur. |
| `tests/` | Testele, câte un director pentru fiecare pachet. |
| `configs/` | Fișierele de configurare. |
| `data/` | Ce scrie gateway-ul: registrul și cheile. Nu ajunge în git. |
| `docs/` | Documentația. |

## Drumul unei cereri

**Mai întâi, agentul cere un token.** O face o dată la câteva minute:

| Pas | Ce se întâmplă | Unde |
|---|---|---|
| 1 | Agentul trimite ID-ul, secretul și numele taskului la `/nexus/identity/token` | `identity/token_handler.go` |
| 2 | Are prea multe încercări greșite? | `identity/ratelimit.go` |
| 3 | E suspendat? | `control/suspension.go` |
| 4 | Secretul e corect? | `identity/registry.go`, `identity/secret.go` |
| 5 | Primește tokenul semnat | `identity/issuer.go`, `identity/token.go` |

**Apoi, cu tokenul, trimite cereri obișnuite**, de exemplu la `/v1/openai/chat/completions`. Toată secvența e în `proxy/server.go`:

| Pas | Ce se întâmplă | Unde | Dacă nu trece |
|---|---|---|---|
| 1 | Citește cererea și recunoaște tool-ul apelat | `parser/parser.go`, `mcp/` | `400` |
| 2 | Alege destinația după începutul adresei | `proxy/route.go` | `404` |
| 3 | Verifică tokenul și permisiunea, apoi dacă tool-ul e pe listă | `identity/validator.go`, `proxy/route.go` | `401`, `403` |
| 4 | Verifică bugetul și rezervă costul maxim | `finops/enforcer.go`, `finops/tracker.go` | `429` |
| 5 | Scrie cererea în registru | `compliance/sink.go`, `compliance/chain.go` | `503` |
| 6 | Înlocuiește tokenul cu cheia reală și trimite | `proxy/forward.go` | `502` |
| 7 | Citește câți tokeni s-au consumat și notează costul | `proxy/spend.go`, `usage/`, `finops/recorder.go` | – |
| 8 | Scrie rezultatul în registru | `compliance/sink.go` | – |

Ordinea contează. Cererea e scrisă în registru **înainte** să plece, așa că nu poate exista un apel fără urmă.

---

## Programele: `cmd/`

### `cmd/nexus-gateway/`: serverul

**[`main.go`](../cmd/nexus-gateway/main.go)** pornește și oprește serverul.
- Citește configurația, ocupă portul, construiește gateway-ul, apoi așteaptă cereri.
- Portul e ocupat **înainte** de a deschide vreun fișier. Altfel, un al doilea gateway pornit din greșeală ar putea strica registrul primului.
- La `Ctrl+C` lasă cererile începute să se termine, apoi semnează și închide registrul.

**[`gateway.go`](../cmd/nexus-gateway/gateway.go)** asamblează piesele. Structura `gateway` le ține pe toate, iar `newGateway` le construiește pe rând:
1. `openLedger` verifică registrul și îl deschide. Dacă a fost modificat, gateway-ul nu pornește.
2. `loadIdentity` încarcă agenții și cheia de semnare a tokenurilor.
3. `restoreKillSwitch` reface din registru agenții suspendați și tokenurile revocate.
4. `loadBudgets` încarcă bugetele.
5. `buildProxy` leagă totul de proxy.

**[`routes.go`](../cmd/nexus-gateway/routes.go)** e lista adreselor: care sunt publice, care cer tokenul de admin și care merg la proxy. Aici vezi cel mai repede ce expune gateway-ul.

### Celelalte programe

**[`nexus-agentctl/main.go`](../cmd/nexus-agentctl/main.go)** e unealta de administrare. Generează intrarea pentru un agent nou (`-agent-id`, `-gen-secret`), tokenul de admin (`-gen-admin-token`) și afișează cheia publică dintr-un fișier (`-show-pubkey`). Doar afișează, nu scrie nimic pe disc.

**[`nexus-bench/main.go`](../cmd/nexus-bench/main.go)** măsoară cât încetinește gateway-ul cererile. Compară apelul direct cu apelul prin gateway, fără și cu registru. Se pornește cu `make bench`.

**`nexus-demo/`** e demo-ul din browser (`make demo`). Are două pagini: povestea unui asistent păcălit, cu și fără Nexus, și mecanismele pas cu pas (`/steps`). Paginile sunt în engleză.
- [`main.go`](../cmd/nexus-demo/main.go) servește cele două pagini și primește comenzile lor.
- [`lab.go`](../cmd/nexus-demo/lab.go) pregătește laboratorul pentru ambele pagini. Compilează gateway-ul real, îl pornește într-un director temporar și pune în spatele lui servicii false.
- [`story.go`](../cmd/nexus-demo/story.go) are cele 6 scene ale poveștii: o zi normală, ștergerea emailurilor, furtul cheii, bucla, oprirea și registrul. Trimite aceleași comenzi direct la servicii și prin Nexus. Tot aici sunt modelul și căsuța de email false.
- [`story.html`](../cmd/nexus-demo/story.html) e pagina poveștii, cu cele două lumi una lângă alta. Verdictele sunt calculate din răspunsurile primite, nu scrise dinainte.
- [`steps.go`](../cmd/nexus-demo/steps.go) are cei 9 pași: fără token, token, cheie, tool-uri, păcăleală, revocare, suspendare, buget și audit.
- [`steps.html`](../cmd/nexus-demo/steps.html) e pagina pașilor, cu explicațiile.

---

## Codul principal: `internal/`

### `proxy/`: inima gateway-ului

**[`server.go`](../internal/proxy/server.go)** conține `ServeHTTP`, adică cei 8 pași de mai sus, în ordine. Dacă citești un singur fișier, citește-l pe acesta.
- Funcția `reject` refuză o cerere: motivul complet merge în registru, iar agentul primește un mesaj scurt.

**[`route.go`](../internal/proxy/route.go)** decide unde merge cererea.
- `matchRoute` alege destinația. Câștigă prefixul cel mai lung, deci `/v1/openai` are prioritate față de `/v1`.
- `scopeFor` spune ce permisiune e necesară: cea a tool-ului, dacă destinația are `tool_scopes`, altfel cea generală. Un tool care nu e în listă e refuzat cu `403`.

**[`forward.go`](../internal/proxy/forward.go)** trimite cererea la destinație.
- `rewriteRequest` e locul în care **tokenul agentului e scos și cheia reală e pusă**. Șterge `Authorization`, `X-Api-Key` și `Cookie`, apoi adaugă cheia.
- Dacă destinația nu răspunde, agentul primește `502`.

**[`spend.go`](../internal/proxy/spend.go)** urmărește răspunsul, ca să se știe cât a costat.
- Un răspuns obișnuit e citit, măsurat și trimis neschimbat.
- Un răspuns în streaming trece direct la agent, bucată cu bucată. Costul se calculează la final.

**[`hooks.go`](../internal/proxy/hooks.go)** definește ce îi trebuie proxy-ului: cineva care verifică identitatea, cineva care verifică bugetul și cineva care notează costul. Proxy-ul nu știe cine sunt aceștia, deci pot fi înlocuiți ușor în teste.

### `parser/` și `mcp/`: ce cere agentul

**[`parser/parser.go`](../internal/parser/parser.go)** transformă cererea HTTP într-un `RequestMeta`, o fișă care o însoțește prin toți pașii.
- Fișa conține adresa, protocolul, tool-ul apelat și, după verificare, identitatea agentului.
- Valorile secrete din antete apar doar ca `[REDACTED]`.
- Atenție la două câmpuri asemănătoare. `AgentID` e ce **pretinde** agentul, iar `VerifiedAgentID` e ce **dovedește** tokenul. Deciziile folosesc doar al doilea.

**[`mcp/protocol.go`](../internal/mcp/protocol.go)** recunoaște mesajele MCP, protocolul prin care agenții apelează tool-uri, și scoate numele tool-ului.

**[`mcp/fields.go`](../internal/mcp/fields.go)** previne o păcăleală. Un agent ar putea trimite `{"name":"delete_email","Name":"read_email"}`, sperând că gateway-ul vede un nume și serverul pe celălalt. `ExactFields` semnalează câmpurile duplicate sau scrise cu alte majuscule, iar cererea e refuzată acolo unde tool-urile au permisiuni proprii.

### `identity/`: cine e agentul

**[`token_handler.go`](../internal/identity/token_handler.go)** servește `/nexus/identity/token`, **singurul loc unde agentul își trimite secretul**. Verifică tot și răspunde cu tokenul. Agentul poate cere mai puține permisiuni decât are, niciodată mai multe.

**[`registry.go`](../internal/identity/registry.go)** încarcă lista agenților din `agents.json` și verifică secretul (`Authenticate`). Un agent inexistent durează la fel de mult ca un secret greșit, ca să nu se poată ghici ce agenți există.

**[`secret.go`](../internal/identity/secret.go)** transformă secretele în hash-uri PBKDF2, cu 600.000 de iterații. Cine fură `agents.json` nu obține secretele și le ghicește foarte greu.

**[`ratelimit.go`](../internal/identity/ratelimit.go)** blochează temporar după prea multe încercări greșite. Implicit, 20 pe minut de la aceeași adresă IP și 5 pe minut pentru același agent de la aceeași adresă.

**[`issuer.go`](../internal/identity/issuer.go)** creează tokenul: cine e agentul, la ce task lucrează, ce are voie, când expiră și un număr unic (`jti`), cu care poate fi revocat.

**[`token.go`](../internal/identity/token.go)** e formatul tokenului. `Sign` îl semnează, iar `Verify` verifică semnătura și valabilitatea. Nimeni nu poate modifica un token fără cheia gateway-ului.

**[`validator.go`](../internal/identity/validator.go)** verifică tokenul **la fiecare cerere**: semnătura, expirarea, revocarea, suspendarea și permisiunea. După ce semnătura e confirmată, completează câmpurile `Verified…` din `RequestMeta`, chiar dacă cererea e refuzată apoi. Așa, registrul spune cine a încercat.

**[`revocation.go`](../internal/identity/revocation.go)** ține lista tokenurilor revocate. Le uită după 24 de ore, când oricum au expirat.

### `finops/` și `usage/`: cât cheltuie

**[`finops/policy.go`](../internal/finops/policy.go)** are limitele fiecărui agent: buget pe zi, tokeni per task și cost maxim per cerere. Cine nu are limite proprii le primește pe cele implicite. Modificările făcute din API rămân doar în memorie, deci se pierd la repornire.

**[`finops/tracker.go`](../internal/finops/tracker.go)** ține minte cât a cheltuit fiecare agent azi. `Authorize` rezervă costul maxim înainte de cerere, iar `Release` îl eliberează după. Fără rezervare, 500 de cereri simultane ar trece toate, pentru că niciuna nu a fost încă plătită. Contorul e în memorie și se resetează la miezul nopții UTC sau la repornire.

**[`finops/enforcer.go`](../internal/finops/enforcer.go)** leagă limitele de contor, **înainte** de cerere: mai are agentul voie?

**[`finops/recorder.go`](../internal/finops/recorder.go)** notează costul **după** răspuns: tokeni ÷ 1000 × prețul din configurație.

**[`finops/handlers.go`](../internal/finops/handlers.go)** are adresele pentru consum, limite și panoul web, iar **[`finops/dashboard.html`](../internal/finops/dashboard.html)** e panoul propriu-zis. Pagina nu conține date; le cere cu tokenul de admin pe care îl introduci.

**[`usage/usage.go`](../internal/usage/usage.go)** citește câți tokeni a consumat un răspuns obișnuit. Știe formatele OpenAI și Anthropic.

**[`usage/stream.go`](../internal/usage/stream.go)** face același lucru pentru streaming, unde cifrele vin împrăștiate în mai multe bucăți.

### `audit/` și `compliance/`: ce s-a întâmplat

**[`audit/sink.go`](../internal/audit/sink.go)** definește cele trei evenimente raportate de proxy: cerere primită, răspuns trimis, cerere refuzată. `Fanout` le trimite în mai multe locuri deodată, aici în terminal și în registru.

**[`audit/stdout.go`](../internal/audit/stdout.go)** le scrie în terminal. Aici nu ajunge textul prompturilor.

**[`compliance/record.go`](../internal/compliance/record.go)** definește un rând din registru: cine, ce, când, decizia și motivul. Are și tipurile de evenimente și `computeHash`, amprenta unui rând. Nu redenumi și nu muta câmpurile din `Record`: registrele existente nu s-ar mai verifica.

**[`compliance/chain.go`](../internal/compliance/chain.go)** scrie în registru.
- Fiecare rând conține amprenta celui dinainte. Dacă schimbi un rând, lanțul se rupe.
- `Append` se întoarce abia când rândul e sigur pe disc. Cererile simultane împart aceeași scriere, ca să meargă repede.
- Dacă discul se umple la jumătatea unui rând, bucata scrisă e tăiată, ca registrul să rămână valid.

**[`compliance/anchor.go`](../internal/compliance/anchor.go)** apără de un atac mai isteț: cineva rescrie tot fișierul și recalculează toate amprentele. Din când în când (implicit la 100 de rânduri sau 60 de secunde), capătul lanțului e **semnat** cu o cheie separată. Fără cheie, semnătura nu poate fi refăcută.

**[`compliance/verify.go`](../internal/compliance/verify.go)** verifică totul: rândurile, legăturile și semnăturile. Rulează la pornire și la `/nexus/compliance/verify`, care răspunde cu `409` dacă găsește o problemă.

**[`compliance/sink.go`](../internal/compliance/sink.go)** transformă evenimentele proxy-ului în rânduri de registru. Păstrează amprenta întregului prompt și, în clar, **primii 4 KB din el**. Ține cont de asta dacă prompturile conțin date sensibile; limita se schimbă cu `max_prompt_excerpt_bytes`.

### `control/`: oprirea de urgență

**[`suspension.go`](../internal/control/suspension.go)** ține lista agenților opriți. Suspendarea are efect imediat, inclusiv pentru tokenurile deja primite.

**[`handlers.go`](../internal/control/handlers.go)** are adresele operatorului: `suspend`, `resume`, `revoke` și `suspended`. Fiecare acțiune e scrisă și în registru. Dacă scrierea eșuează, răspunsul e `500`: acțiunea e activă, dar nu supraviețuiește unei reporniri.

**[`restore.go`](../internal/control/restore.go)** recitește registrul la pornire și reface suspendările și revocările. Altfel, o simplă repornire ar anula oprirea de urgență.

### Pachete mici, folosite de celelalte

**[`config/config.go`](../internal/config/config.go)** citește și verifică fișierul de configurare. Dacă lipsește ceva important, gateway-ul nu pornește și îți spune ce lipsește. Tot aici sunt valorile implicite.

**[`config/upstream.go`](../internal/config/upstream.go)** descrie o destinație: adresă, preț, permisiuni și **numele variabilei de mediu** cu cheia API. Cheia în sine nu stă niciodată în fișier.

**[`keystore/keystore.go`](../internal/keystore/keystore.go)** salvează și încarcă cheile de semnare, cu acces doar pentru proprietarul fișierului. Dă fiecărei chei un identificator (`kid`), ca să poată fi schimbată fără să invalideze imediat tokenurile vechi.

**[`admin/auth.go`](../internal/admin/auth.go)** verifică tokenul de admin. În configurație stă doar amprenta lui.

**[`httpjson/httpjson.go`](../internal/httpjson/httpjson.go)** are trei funcții comune pentru adresele `/nexus/…`: verifică metoda HTTP, citește JSON, scrie JSON.

---

## Clientul Go: `sdk/`

**[`client.go`](../sdk/client.go)** e ce folosește un agent scris în Go. Cere tokenul, îl păstrează, îl reînnoiește cu 30 de secunde înainte să expire și îl pune pe fiecare cerere.
- `Do` trimite o cerere.
- `HTTPClient` dă un client gata de folosit în alte biblioteci, de exemplu în cea de la OpenAI.

**[`examples/basic/main.go`](../sdk/examples/basic/main.go)** e cel mai mic agent posibil.

---

## Testele: `tests/`

Fiecare director din `tests/` verifică pachetul cu același nume din `internal/`. Testele folosesc doar funcțiile publice, exact ca restul codului.

| Director | Ce dovedește |
|---|---|
| `proxy/` | Cererile ajung unde trebuie, cheia reală nu se pierde, iar corpurile ambigue sunt refuzate. |
| `parser/`, `mcp/` | Mesajele sunt recunoscute corect. `fuzz_test.go` încearcă date aleatoare. |
| `identity/` | Tokenurile false, expirate sau revocate sunt respinse, iar ghicirea secretului e blocată. |
| `finops/` | Bugetul rezistă la 500 de cereri simultane (`concurrency_test.go`). |
| `usage/` | Tokenii sunt numărați corect, oricum ar fi tăiat streamul. |
| `compliance/` | Modificările, ștergerile și rescrierea completă a registrului sunt prinse. `disk_full_test.go` simulează discul plin. |
| `control/` | Suspendările și revocările rămân după repornire. |
| `config/`, `keystore/`, `admin/` | Configurațiile greșite, cheile modificate și tokenurile de admin false sunt respinse. |
| `gateway/` | Pornește programul real: fiecare adresă cere tokenul potrivit, iar un port ocupat nu strică nimic. |
| `demo/` | Toate scenele și toți pașii din demo dau rezultatul explicat în pagină. |
| `mcp-e2e/` | Clientul și serverul MCP oficiale comunică prin gateway. E modul separat și cere Go 1.25. |

Testul clientului Go e în `sdk/tests/`, pentru că `sdk/` e modul separat.

| Comandă | Ce rulează |
|---|---|
| `make test` | testele gateway-ului |
| `make test-all` | la fel, plus SDK |
| `make test-race` | la fel ca `test-all`, dar caută și conflicte între cereri simultane |
| `make test-mcp` | testul cu MCP-ul oficial |

---

## Configurare și date

| Fișier | Rol |
|---|---|
| [`configs/config.json`](../configs/config.json) | Configurația principală: port, destinații, permisiuni, registru. |
| [`configs/agents.json`](../configs/agents.json) | Agenții, cu hash-ul secretului și permisiunile lor. |
| [`configs/finops_policies.json`](../configs/finops_policies.json) | Bugetele. |
| `configs/*.local.json` | Configurația ta locală. Nu ajunge în git. |
| `data/compliance_ledger.jsonl` | Registrul, câte un eveniment pe rând. |
| `data/compliance_anchors.jsonl` | Semnăturile registrului. |
| `data/*.key.json` | Cheile de semnare. **Nu le trimite nimănui.** |
| [`Makefile`](../Makefile) | Toate comenzile `make`. |
| [`go.mod`](../go.mod), [`go.work`](../go.work) | Definesc modulul Go și îl leagă de `sdk/`. |
| [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) | Testele rulate automat pe GitHub. |
| [`docs/THREAT_MODEL.md`](THREAT_MODEL.md) | De ce atacuri apără gateway-ul și de care nu. |
| [`docs/MCP.md`](MCP.md) | Detalii despre permisiunile pe tool. |

## Unde modific dacă vreau să…

| Vreau să… | Merg la |
|---|---|
| adaug un agent | `nexus-agentctl`, apoi `configs/agents.json` |
| adaug un serviciu sau un model nou | `configs/config.json`, lista `upstreams` |
| dau unui tool permisiune proprie | `configs/config.json`, `tool_scopes` |
| schimb un buget | `configs/finops_policies.json` |
| adaug o verificare la fiecare cerere | `internal/proxy/server.go` |
| schimb ce trimit destinației | `internal/proxy/forward.go` |
| adaug o adresă `/nexus/…` | `cmd/nexus-gateway/routes.go` |
| suport un furnizor care raportează altfel tokenii | `internal/usage/` |
| scriu altceva în registru | `internal/compliance/record.go` (adaugă câmpuri cu `omitempty`) și `sink.go` |
| adaug o opțiune de configurare | `internal/config/config.go` |

## Dicționar

| Termen | Înseamnă |
|---|---|
| **Upstream** | Destinația: OpenAI, Anthropic sau un serviciu intern. |
| **Token (identitate)** | Legitimația temporară a agentului. E un JWT semnat, cu un identificator în stil SPIFFE. Nu e un JWT-SVID standard. |
| **Token (consum)** | Unitatea în care modelele AI măsoară textul și costul. |
| **Scope** | O permisiune, de exemplu `tools:email:read`. |
| **Hash** | Amprenta unor date: dacă schimbi o literă, amprenta e alta. |
| **Ledger** | Registrul de audit. |
| **Anchor** | Semnătura pusă periodic pe registru. |
| **Kill switch** | Oprirea de urgență a unui agent. |
| **Fail-closed** | Dacă registrul nu poate fi scris, cererea e refuzată, nu lăsată să treacă. |
| **SSE / streaming** | Răspunsul vine bucată cu bucată, pe măsură ce e generat. |
| **MCP** | Protocolul prin care agenții apelează tool-uri. |
