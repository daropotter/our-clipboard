# Our Clipboard — założenia aplikacji

Data: 2026-10-23. Status: projekt do implementacji, nie deklaracja przetestowanego działania.

Dokument zbiera ustalenia z rozmowy. Elementy oznaczone jako **rekomendacja** lub **do doprecyzowania** nie są jeszcze ostatecznymi decyzjami. Przykłady poleceń pokazują projektowany interfejs, a nie istniejące obecnie komendy.

## 1. Cel i zakres

Aplikacja automatycznie współdzieli schowek między zaufanymi komputerami z Windows, macOS i Linuksem. Skopiowanie tekstu na dowolnym aktywnym komputerze powoduje przekazanie zmiany pozostałym i ustawienie ich schowków.

- Pierwsza wersja obsługuje wyłącznie zwykły tekst, w tym tekst wielowierszowy i Unicode.
- Linux musi działać zarówno pod X11, jak i natywnie pod Waylandem.
- Sieć nie ma jednego stałego hosta ani wymaganego komputera głównego.
- Topologia i wybór drogi dostarczenia są przezroczyste dla użytkownika.
- Połączenia są szyfrowane, a urządzenia rozpoznawane kryptograficznie.
- Dołączenie wymaga świadomego potwierdzenia po obu stronach. Samo wykrywanie grup i dróg może działać stale, bez włączania okna parowania.
- Współdzielenie haseł i innych sekretów jest zamierzoną funkcją, nie błędem. Nie pomijamy ich automatycznie na podstawie heurystyk ani oznaczenia treści jako poufnej.
- Historia schowka jest poza zakresem. Krótkotrwały bufor do ponawiania dostarczenia nie jest historią dostępną do przeglądania.
- Plan rozwoju: tekst, następnie obrazy, w dalszej przyszłości pliki.

Schowek traktujemy jako bieżący stan, nie archiwum wszystkich naciśnięć Ctrl+C. Wartości bardzo szybko nadpisane przed ich odczytaniem przez aplikację mogą zostać pominięte.

## 2. Pojęcia i role

| Pojęcie | Znaczenie |
| --- | --- |
| Urządzenie / klient | Komputer z trwałą tożsamością kryptograficzną, należący do grupy i synchronizujący schowek. |
| Grupa | Zbiór wzajemnie zaufanych urządzeń wraz z podpisanym stanem członkostwa. |
| Zaufany węzeł przekazujący | Każdy klient grupy może pełnić tę rolę domyślnie. Przekazuje oryginalne zdarzenia, nie podszywając się pod ich źródło. Jest uprawniony do poznania treści. |
| Przekaźnik transportowy | Węzeł zapewniający drogę dla zaszyfrowanego ruchu wielu niezależnych grup. Nie musi należeć do żadnej i nie otrzymuje kluczy pozwalających odczytywać schowek. |
| Sesja synchronizacji | Okres aktywnego udziału klienta w wymianie schowka; może przetrwać niezamierzoną utratę sieci, ale nie świadome rozłączenie ani restart aplikacji. |
| Manifest członkostwa | Uwierzytelniony stan grupy: urządzenia, klucze publiczne, uprawnienia i powiązanie z wcześniejszym stanem. |
| Publiczna tożsamość grupy | Trwały identyfikator i fingerprint związany kryptograficznie z początkowym stanem grupy. Sam identyfikator nie jest sekretem ani dowodem prawa dostępu. |
| Idle | Pełnoprawny, połączony klient, który nadal odbiera i przekazuje wiadomości, ale nie odczytuje ani nie ustawia własnego schowka. Najnowsza ważna zmiana może zostać zastosowana po wyjściu z Idle w ramach pierwotnego TTL. |

**Rekomendacja:** jeden klient uczestniczy naraz w jednej aktywnej grupie. Nie tworzymy automatycznych mostów pomiędzy niezależnymi grupami.

## 3. Topologia i dostarczanie

Przykładowa poprawna topologia:

```text
A ─── B ─── C
      │
      D
```

A może mieć połączenie wyłącznie z B. Wysyła zmianę do B, a B zapewnia jej dalsze przekazanie do C i D. A nie musi ustanawiać osobnych połączeń z każdym odbiorcą.

- Nie wprowadzamy uprawnienia „może być członkiem, ale nie może przekazywać”. Każdy klient może przekazywać wiadomości; stan runtime, np. wyłączony klient lub Idle, nie jest osobną klasą członkostwa.
- Klient może jednocześnie inicjować i przyjmować połączenia.
- Dopuszczamy wiele dróg, połączenia bezpośrednie i dostarczanie wieloskokowe.
- Przekazywanie nie tworzy nowego zdarzenia: cały podpisany envelope jest niezmienny, łącznie ze źródłem, treścią, identyfikatorem, czasem i TTL. B przekazuje zdarzenie A; C wie, że autorem jest A, a B był tylko poprzednim skokiem.
- Duplikaty nie powodują ponownego ustawiania schowka ani niekończącego się rozsyłania.
- Dobór połączeń nie może wymagać pełnej siatki, w której każdy utrzymuje połączenie z każdym.
- Klient stale odkrywa alternatywne połączenia i utrzymuje możliwie wiele użytecznych dróg w ramach limitów zasobów, nie dopiero po awarii jedynego mostu.
- Po awarii drogi klient automatycznie korzysta z alternatywy lub jej szuka, bez ponownego parowania. Jeśli A ma działającą drogę do D, utrata B nie powinna wymagać ręcznej ingerencji.
- Przynależność do grupy nie zależy od aktualnego adresu IP ani rodzaju transportu. Architektura ma pozwalać później dodać np. Bluetooth bez zmiany tożsamości i ponownego tworzenia grup.

Preferujemy drogi lokalne i bezpośrednie. Używamy innych klientów lub przekaźników, gdy są potrzebne. Dobór dokładnego algorytmu trasowania jest zadaniem implementacyjnym; nie wprowadzamy stałego lidera do przesyłania schowka.

Warunkiem dostarczenia jest istnienie działającej ścieżki w czasie ważności wiadomości. Jeden osiągalny komputer wystarczy, jeżeli pozostali mogą się z nim połączyć i może on przekazać ruch. Sam dostęp wszystkich komputerów do Internetu nie gwarantuje wzajemnej osiągalności.

Brak stałego hosta nie usuwa fizycznych wąskich gardeł: awaria jedynego dostępnego mostu może podzielić sieć do czasu znalezienia innej drogi.

### 3.1. Dostarczenie do grupy i ACK od odbiorców

- Potwierdzenie od sąsiada nie jest potwierdzeniem dostarczenia całej grupie.
- Źródło śledzi wynik osobno dla członków objętych danym zdarzeniem, na podstawie przyjętego manifestu i jawnych stanów gotowości. Nieznanego stanu nie traktuje jak potwierdzonego Idle.
- ACK odbiorcy jest uwierzytelniony i wskazuje hash/identyfikator zdarzenia, odbiorcę, sesję oraz wynik: zastosowano, odebrano do bufora Idle, pominięto z określonego powodu albo błąd. Oryginalny ACK może wrócić inną drogą niż tekst.
- B nie wystawia ACK za C. Może przekazać oryginalny ACK C albo zgłosić lokalny brak drogi, który nie dowodzi globalnej nieosiągalności C.
- ACK samego transportu lub odebrania do bufora nie jest ACK ustawienia schowka.
- Brak ACK po limicie oczekiwania oznacza „niepotwierdzone”, a nie pewność, że urządzenie jest wyłączone. Odbiorca mógł zastosować tekst, a odpowiedź mogła zginąć.
- Ponawiamy po innych dostępnych drogach w granicach TTL. Wygaśnięcie tekstu nie zabrania odebrania spóźnionego ACK o zastosowaniu, które nastąpiło jeszcze w terminie.
- Offline, Idle i klient bez lokalnego schowka nie są prezentowani jako odbiorcy, na których treść została ustawiona. Dla Idle pokazujemy osobno odbiór/buforowanie; po wyjściu z Idle klient może potwierdzić zastosowanie wciąż ważnej zmiany. UI odróżnia te stany od braku kontaktu i nie ogłasza ustawienia schowka na podstawie pierwszego skoku.

W łańcuchu `A–B–C–D–E`, po utracie C, B może zastosować tekst i potwierdzić A, ale A nadal nie ma potwierdzeń od D/E. Analogicznie D nie uznaje ACK od E za potwierdzenie dostarczenia A/B. Obie części wykrywają niepełne dostarczenie i szukają alternatywnej drogi.

### 3.2. Redundancja bez nieograniczonego floodingu

Dopuszczamy wielodrogowe rozsyłanie z deduplikacją i ciepłe połączenia zapasowe. Nie wymagamy pełnej siatki jako warunku działania, ale też jej nie zabraniamy dla małej grupy.

**Ustalone:** przed pełną treścią można przesłać mały nagłówek/ofertę z hashem całego niezmiennego envelope, identyfikatorem i metadanymi potrzebnymi do podjęcia decyzji, w tym rozmiarem oraz terminem ważności. Odbiorca odpowiada logicznie:

- `HAVE` — „dzięki, mam tę wiadomość / została już obsłużona, nie przysyłaj ponownie”;
- `WANT` — „nie mam potrzebnej wiadomości, przesyłaj”.

Pełna treść jest przesyłana na żądanie, a po jej odbiorze sprawdzamy hash, podpis, członkostwo i TTL. Sam nagłówek ani częściowy transfer nie oznacza otrzymania poprawnej wiadomości. Dla tego samego hasha odbiorca wybiera jednego dostawcę na czas transferu; w razie awarii może zmienić drogę w ramach pierwotnego TTL. Dopuszczalne wyścigi transferów nadal podlegają deduplikacji.

`HAVE` nie jest ACK ustawienia schowka. Nie oznacza też automatycznie, że węzeł nadal ma pełną treść do udostępnienia innym: może pamiętać tylko przetworzony identyfikator. Jeśli treść jest potrzebna do dalszego przekazania lub zastosowania po Idle, a pozostał tylko hash, należy ją pobrać ponownie od dostępnego źródła, o ile nadal jest ważna. Informacja o możliwości udostępnienia treści musi być odróżniona od samej deduplikacji.

Oferta i odpowiedź są wymieniane w uwierzytelnionym kanale członków; nie ujawniamy ich treści niezaufanemu relayowi. Negocjacja nie modyfikuje oryginalnego envelope i nie odnawia TTL. Limity połączeń, retry i transferów nie mogą powodować trwałego ignorowania znanej działającej alternatywy. ACK i wiadomości kontrolne również wymagają deduplikacji i ograniczeń.

## 4. Tryby działania i przekaźniki

Ta sama aplikacja ma udostępniać co najmniej dwa tryby:

```text
our-clipboard client
our-clipboard client --no-clipboard
our-clipboard relay --listen <adres:port>
```

### 4.1. Klient

- Działa w sesji zalogowanego użytkownika.
- Obserwuje i ustawia schowek.
- Przekazuje zdarzenia innym uprawnionym klientom.
- Udostępnia interfejs parowania, zarządzania grupą i diagnostyki.

Klient i przekaźnik transportowy mogą działać równocześnie na tej samej maszynie. Mają różne domyślne porty, konfigurowalne adresy nasłuchu oraz rozdzielone tożsamości i konfiguracje. Konkretne numery portów dobierzemy przed implementacją. Nie utożsamiamy tożsamości klienta z kluczem serwera relay tylko dlatego, że oba procesy działają na tym samym IP.

Opcjonalny klient `--no-clipboard` jest nadal zaufanym członkiem konkretnej grupy i może przekazywać jej wiadomości na serwerze bez GUI. Nie używa lokalnego schowka ani nie potwierdza jego ustawienia. Nie jest „ślepym” przekaźnikiem wielu obcych grup: ma dostęp do treści swojej grupy i w UI występuje jako klient przekazujący bez schowka. Brak backendu jest tu jawnym wyborem trybu, a nie ukrytym sukcesem uszkodzonego klienta graficznego.

Jeżeli udostępniamy ten wariant headless, nie może on wymagać sesji graficznej do startu lub potwierdzania parowania: potrzebny jest odpowiednik obsługi przez CLI. Brak GUI nie oznacza automatycznej akceptacji przychodzących żądań.

### 4.2. Przekaźnik bez środowiska graficznego

- Musi działać na bezgraficznym serwerze Linux.
- Nie odczytuje ani nie ustawia lokalnego schowka, nawet jeśli taki schowek byłby dostępny.
- Nie wymaga X11, Waylanda, sesji graficznej ani bibliotek interfejsu użytkownika.
- Nie uczestniczy w podejmowaniu decyzji o członkostwie i nie może zatwierdzać dołączania urządzeń.
- Przenosi ruch szyfrowany pomiędzy klientami; nie ma dostępu do tekstu schowka.
- Obsługuje wiele niezależnych grup równocześnie, z izolacją routingu i limitów pomiędzy nimi.
- Nie zapisuje treści ruchu na dysku. Dopuszczalne są ograniczone bufory transportowe w pamięci.
- Może mieć własną tożsamość transportową i mechanizm kontroli dostępu, ale nie jest to członkostwo w grupie schowka.
- Jest konfigurowany z CLI i może działać jako usługa systemowa bez uprawnień administratora podczas normalnej pracy.

Wspólna baza kodu nie musi oznaczać zależności GUI w artefakcie serwerowym. Dopuszczamy osobny wariant kompilacji tego samego programu, pozbawiony komponentów graficznych.

Przekaźnik jest infrastrukturą, nie zaufanym odbiorcą schowka. Nie wystarczy wyłączyć obsługi schowka w zwykłym kliencie, aby uznać go za przekaźnik nieznający treści.

### 4.3. Polityka używania przekaźników

**Ustalone:** publiczne przekaźniki internetowe dodajemy ręcznie. Nie skanujemy Internetu, nie używamy automatycznie infrastruktury dostawcy biblioteki i nie utrzymujemy niejawnej listy publicznych relayów. W LAN można automatycznie odkrywać i używać dostępnych przekaźników, nadal z szyfrowaniem end-to-end i sprawdzaniem tożsamości docelowych klientów.

- Konfiguracja obsługuje więcej niż jeden przekaźnik i zmianę przekaźnika po awarii.
- Przy pierwszym ręcznym dodaniu publicznego przekaźnika pokazujemy i zapisujemy jego fingerprint, w modelu podobnym do SSH/TOFU. Opcjonalne porównanie fingerprintu niezależnym kanałem daje silniejsze potwierdzenie pierwszego połączenia.
- Zmiana zapamiętanego klucza przekaźnika blokuje automatyczne użycie do wyraźnego potwierdzenia. Dotyczy to także przekaźnika znanego wcześniej z LAN; automatyczne wykrywanie nie kasuje wcześniejszego przypięcia klucza.
- Nie wymagamy jednego konkretnego dostawcy ani jednego serwera.
- Publiczne przekaźniki deweloperskie nie stanowią samodzielnej gwarancji działania produkcyjnego.
- Publiczny serwer ma konfigurowalne ograniczenia liczby połączeń, przepustowości i prób nadużycia; może wymagać tokenów dostępu, autoryzowanych urządzeń lub grup.
- Szyfrowanie nie ukrywa przed operatorem wszystkich metadanych sieciowych: może on obserwować adresy, czas i rozmiary transmisji.

Jeżeli konfiguracja wskazuje tylko jeden przekaźnik i nie istnieje inna droga, jego awaria może przerwać synchronizację. Interfejs ma pokazać ten stan, a nie obiecywać nieistniejącą redundancję.

### 4.4. Użycie przekaźnika i autoryzacja grup

1. Klient odkrywa przekaźnik w LAN albo użytkownik ręcznie podaje jego adres i potwierdza fingerprint.
2. Ustanawiany jest kanał transportowy; w razie potrzeby klient przedstawia dowód dopuszczony przez konfigurację serwera.
3. Klient rejestruje swoją osiągalność. Przekaźnik zapewnia drogę do endpointu, ale nie nadaje mu członkostwa.
4. Klienci na końcach ustanawiają własne uwierzytelnione, szyfrowane połączenie i weryfikują aktualne prawa. Przekaźnik nie kończy szyfrowania treści w ich imieniu.
5. Informacje o zaakceptowanej drodze można przekazać członkom grupy. Sposób propagacji administracyjnej listy publicznych relayów wymaga doprecyzowania; nie wolno przy tym ominąć potwierdzenia zmienionego klucza.

Publiczny identyfikator grupy może służyć do wyszukania przestrzeni routingu, przypisania limitu i skonfigurowania allowlisty, ale sam nie jest hasłem. Ograniczony relay wymaga także dowodu posiadania klucza urządzenia i ważnego uprawnienia, np. certyfikatu/capability z ograniczonym zakresem i terminem ważności. Nie wysyłamy mu wspólnego klucza prywatnego grupy.

**Do doprecyzowania:** standard i format takich uprawnień, lista zaufanych wystawców, cofanie dostępu, odnawianie oraz egzekwowanie polityki po połączeniu grup. Autoryzacja do korzystania z relayu i prawo do odczytu schowka pozostają osobnymi sprawami. Relay nie może nadawać członkostwa, a scalenie grup nie może ominąć polityki operatora relayu.

## 5. Wykrywanie i ręczne adresowanie

### 5.1. LAN

- Automatyczne wykrywanie przez mDNS lub równoważny mechanizm lokalny.
- Rozgłaszanie i wykrywanie może działać stale: służy znalezieniu grupy przed dołączeniem, aktualizacji adresów i odkrywaniu alternatywnych dróg.
- Widoczność nie oznacza otwartej zgody na dołączenie. Ograniczona czasowo jest konkretna sesja parowania i kod, nie samo wykrywanie grupy.
- Na liście wykrywania przed dołączeniem UI pokazuje grupę: nazwę i publiczny fingerprint. Nie pokazuje pełnej listy klientów, ich stanów i wewnętrznej topologii. Wybór konkretnego kontaktu odbywa się w tle.
- **Proponowane doprecyzowanie prywatności:** po uwierzytelnieniu konkretnej sesji parowania ujawniamy partnerom zestaw potrzebny do końcowego potwierdzenia, zwłaszcza przy scalaniu grup. Nie jest to publiczny podgląd topologii. Literalne ukrycie wszystkich klientów aż do końca dołączenia byłoby sprzeczne z wcześniejszym wymaganiem zatwierdzenia dokładnej listy; ten wyjątek wymaga potwierdzenia.
- Nie rozgłaszamy publicznie pełnych list członków grupy ani treści schowka.
- Samo ogłoszenie nazwy i publicznego fingerprintu nie jest dowodem aktualnego członkostwa nadawcy. Nie ufamy ogłoszeniu przed poprawną weryfikacją i parowaniem; skopiowana nazwa nie daje dostępu do grupy.
- Nie obiecujemy ukrycia adresu nadającego ogłoszenie ani całkowitej anonimowości: pakiety sieciowe i informacje routingu mają własne metadane.
- Zapamiętane urządzenia odnajdują się i łączą bez ręcznego uruchamiania parowania.
- Multicast nie jest jedyną drogą odtwarzania połączeń ze znanymi urządzeniami.

### 5.2. Internet i ręczny adres

- Można podać adres klienta: IPv4 lub IPv6 oraz port. **Rekomendacja:** dopuścić również nazwę DNS.
- Urządzenie inicjujące może jednostronnie wysłać propozycję parowania na ten adres; odbiorca nie musi wcześniej włączać lokalnego rozgłaszania.
- Odbiorca musi świadomie przyjąć propozycję i zatwierdzić wynik. Sama osiągalność portu nie daje żadnego zaufania.
- Odbiorca może odrzucać przychodzące propozycje, a aplikacja ogranicza ich częstość i uciążliwość.
- Ręczny adres jest punktem kontaktu z grupą. UI nadal przedstawia grupę i jej fingerprint, a nie uznaje wybranego IP za stałego właściciela grupy.
- IP służy do odnalezienia urządzenia, nie jako dowód jego tożsamości.
- Bezpośrednio wskazany klient musi mieć osiągalny port i odpowiednią konfigurację NAT/firewalla. W przeciwnym razie potrzebna jest inna droga.

Adres klienta do parowania i adres przekaźnika to różne ustawienia. Podanie adresu przekaźnika nie dołącza go do grupy ani nie identyfikuje automatycznie konkretnego klienta za nim.

Po wybudzeniu, zmianie Wi-Fi, VPN lub interfejsu sieciowego klient sam ponawia próby połączenia. Odkrywanie aktualnych adresów i zmiana przekaźników nie mogą omijać sprawdzania zapamiętanej tożsamości.

## 6. Tożsamość i kryptografia

- Każde urządzenie ma trwałą parę kluczy; restart nie tworzy nowej tożsamości.
- Klucze prywatne nigdy nie są przekazywane innym urządzeniom.
- Klucze publiczne pozwalają rozpoznawać urządzenia i weryfikować podpisy.
- Wymieniana lista kluczy musi być uwierzytelniona i związana z zatwierdzonym członkostwem, nie tylko przesłana przez sieć.
- Treść połączeń szyfruje sprawdzony protokół, np. QUIC z TLS 1.3. Nie projektujemy własnego szyfru.
- Trwały klucz tożsamości nie jest wspólnym hasłem grupy ani kluczem służącym wszystkim do odszyfrowywania schowka.
- Zdarzenia przekazywane przez klientów zachowują weryfikowalne pochodzenie.
- Klient nie przyjmuje tekstu od nieuprawnionego urządzenia tylko dlatego, że poprawnie ustanowiło ono szyfrowane połączenie.
- Połączenie jest szyfrowane również w LAN i podczas korzystania z ręcznego IP.
- Stosujemy gotowe, sprawdzone algorytmy, protokoły i implementacje odpowiednie do danego zastosowania. Własne reguły członkostwa i ich połączenie z transportem wymagają przeglądu bezpieczeństwa; sam wybór dobrego szyfru nie dowodzi poprawności całości.

**Rekomendacja:** przechowywanie sekretów klienta przez systemowe mechanizmy ochrony kluczy. W trybie serwerowym potrzebna jest ścieżka bez graficznego keyringa, z odpowiednimi uprawnieniami do plików i bez niejawnego przechodzenia na niezabezpieczony zapis.

Model zagrożeń obejmuje niezaufaną sieć, podszywanie się pod urządzenia, podmianę kluczy, nieuprawnione dołączenie i odtwarzanie starych wiadomości. Nie gwarantujemy ochrony przed złośliwym oprogramowaniem kontrolującym uprawniony komputer. Członek grupy może czytać schowek; prawo do zatwierdzania nowych członków jest domyślne, z proponowaną możliwością jego niewydania opisaną w sekcji 8.1.

### 6.1. Tożsamość grupy bez wspólnego klucza administratora

**Proponowane rozwiązanie:** publiczny identyfikator/fingerprint jest związany ze zweryfikowanym początkowym manifestem, np. przez hash jego kanonicznej postaci. Bieżące operacje zatwierdzają uprawnione urządzenia własnymi kluczami i dowodami uprawnień. Weryfikacja nie wymaga stale dostępnego założyciela ani jednego współdzielonego klucza administratora.

Nie proponujemy kopiowania jednego prywatnego klucza grupy na wszystkie komputery. Usunięty komputer zachowałby jego kopię i mógłby nadal podszywać się pod grupę przed relayem. Taki sekret podważałby też rozróżnienie członków z prawem zapraszania i bez niego. Publiczna tożsamość, członkostwo, prawo wystawiania uprawnień i klucze szyfrowania to odrębne elementy.

Po połączeniu grup zachowujemy ich dotychczasowe tożsamości jako zweryfikowane aliasy wspólnej grupy, połączone podpisaną operacją obu stron. Nie musimy wymieniać prywatnych kluczy, aby utrzymać stare identyfikatory i ścieżki odnajdywania. Szczegółowy format łańcucha zaufania pozostaje do zaprojektowania.

## 7. Parowanie i obustronne potwierdzanie

1. Klient wybiera grupę widoczną w UI albo wskazuje ręczny adres jej punktu kontaktowego.
2. Jeden uprawniony członek grupy przyjmuje obsługę prośby i świadomie akceptuje rozpoczęcie procesu; wnioskodawca zatwierdza jednego przedstawionego partnera sesji, nie wybiera z publicznej listy członków.
3. Jeden komputer wyświetla jednorazowy kod sześciocyfrowy, wpisywany na drugim.
4. Gotowy protokół PAKE, np. SPAKE2, uwierzytelnia wymianę i wiąże ją z tożsamościami obu urządzeń.
5. Strony wymieniają uwierzytelnione informacje potrzebne do przygotowania zmiany grupy.
6. Oba komputery pokazują konsekwencje i dokładny zestaw urządzeń objętych zmianą.
7. Użytkownik zatwierdza zmianę na obu komputerach.
8. Dopiero po poprawnym zakończeniu obu potwierdzeń i uzgodnieniu członkostwa można rozpocząć synchronizację.

Kod ma krótki termin ważności i nie jest używany ponownie. Jest przypisany do konkretnej prośby, grupy i obu tożsamości klientów, z dowodem posiadania odpowiednich kluczy. Ten sam kod podany przez inne urządzenie nie może zatwierdzić jego dołączenia. Zmiana partnera wymaga nowej sesji i kodu.

Nie wysyłamy kodu jako jawnego hasła ani nie używamy go bezpośrednio do szyfrowania tekstu. W parowaniu zdalnym użytkownik przekazuje go między stronami poza niezweryfikowanym kanałem aplikacji. Samo związanie z identyfikatorem klienta nie zastępuje uwierzytelnienia kodem.

Samo kliknięcie „akceptuj” na obu komputerach nie zastępuje uwierzytelnienia kryptograficznego: bez niego napastnik mógłby pośredniczyć w dwóch osobnych połączeniach. Zachowujemy sześciocyfrowy kod także dla ręcznego IP.

Propozycja parowania, kod, identyfikatory urządzeń, wersja protokołu i zatwierdzona zmiana członkostwa muszą być ze sobą kryptograficznie powiązane. Anulowanie, upływ czasu lub zmiana wyświetlanego zestawu unieważnia niedokończone potwierdzenia.

### 7.1. Który członek grupy obsługuje prośbę

**Wymaganie prywatności:** obsługa prośby nie wymaga wysyłania wnioskodawcy listy członków, ich adresów ani wewnętrznej topologii. Rozesłanie prośby wewnątrz grupy nie oznacza rozesłania listy grupy na zewnątrz.

**Doprecyzowana rekomendacja flow:**

1. Wnioskodawca kieruje jedną prośbę z unikalnym identyfikatorem do grupy przez odkryty lub ręcznie wskazany punkt kontaktowy.
2. Prośba jest deduplikowana i przekazywana uprawnionym członkom wyłącznie wewnątrz grupy. Można też obsługiwać ich kolejno; ten szczegół nie zmienia zewnętrznego interfejsu.
3. Chętni zgłaszają gotowość do obsługi wewnątrz grupy/punktu kontaktowego. Nie wysyłamy wszystkich zgłoszeń wnioskodawcy jako listy kandydatów.
4. Na zewnątrz przedstawiamy jednego obsługującego klienta. Wnioskodawca akceptuje lub odrzuca tę jedną sesję i wiąże ją kryptograficznie z identyfikatorem prośby oraz kluczami obu stron.
5. Pozostałe zgłoszenia nie tworzą dodatkowych ważnych kodów. Gdy trzeba zmienić obsługującego, poprzednia sesja jest unieważniana i powstaje nowy kod; nie przekazujemy tego samego kodu następnemu członkowi.

Nie zakładamy idealnej globalnej kolejności kliknięć w rozdzielonej sieci. Wnioskodawca wiąże się z jedną sesją; szczegóły wewnętrznego rozstrzygania równoległych zgłoszeń pozostają implementacyjne.

Minimalny kompromis to poznanie publicznej tożsamości jednego partnera parowania, potrzebnej do uwierzytelnienia i związania kodu. Nie wymaga to ujawnienia reszty członków. Dokładna lista przy końcowym, uwierzytelnionym potwierdzeniu scalenia jest osobnym wyjątkiem prywatności opisanym w sekcji 5.1, nie elementem publicznego wybierania partnera.

Brak odpowiedzi może prowadzić do wyboru innego kandydata. **Proponowana zasada bezpieczeństwa:** świadome odrzucenie kończy daną prośbę zamiast automatycznie szukać kolejnego członka, który ją zaakceptuje. Dokładne zachowanie odrzucenia pozostaje do zatwierdzenia.

**Do ustalenia:** czy uprawniony członek może także inicjować zaproszenie nowego klienta. Rekomendujemy dopuścić oba kierunki inicjacji. Zaproszenie nadal wymaga zgody nowego klienta, sześciocyfrowej sesji i obu końcowych potwierdzeń; samo wysłanie zaproszenia nikogo nie dodaje. Nie zmienia to zasady, że „opuść dotychczasową grupę i dołącz sam” może wybrać tylko inicjujący za siebie.

### 7.2. Próby, cooldown i blokada

- Jedna sesja pozwala na maksymalnie 3 próby kodu. Dwie mogą być błędne, a trzecia poprawna; trzeci błędny kod kończy sesję i unieważnia kod.
- Po nieudanej sesji obowiązuje 60 sekund cooldownu przed rozpoczęciem następnej próby parowania.
- Po 3 nieudanych sesjach obowiązuje blokada na 60 minut zamiast krótkiego cooldownu.
- UI jawnie pokazuje pozostałe próby, zakończenie sesji, przyczynę blokady i czas do jej końca, bez ujawniania kodu w logach.
- Przejście przez inny relay, innego obsługującego członka lub ponowne połączenie tego samego kandydata nie powinno zerować limitów. Liczniki i blokady wymagają odpowiedniej trwałości oraz uzgodnienia w grupie.
- Nie karzemy automatycznie za zwykłą awarię transportu tak jak za trzy błędne kody. **Do doprecyzowania:** klasyfikacja innych błędów/wygaśnięć i moment resetowania licznika nieudanych sesji.
- Identyfikacja ograniczanego kandydata obejmuje żądanie i kryptograficzną tożsamość; dodatkowe limity źródeł sieciowych chronią przed rotowaniem kluczy i zalewem nowych żądań. Samo IP nie wystarcza: wiele uczciwych urządzeń może być za jednym NAT-em.
- Nie wprowadzamy globalnej godzinnej blokady całej grupy wywoływanej kilkoma żądaniami napastnika. Szczegóły ograniczeń anonimowego ruchu i propagacji blokad wymagają specyfikacji.

## 8. Członkostwo i łączenie grup

### 8.1. Uprawnienia i delegacja zaufania

- Dowolne aktualnie uprawnione urządzenie grupy może zatwierdzić jej rozszerzenie.
- Przy łączeniu grup wystarcza zatwierdzenie na jednym uprawnionym urządzeniu z każdej strony.
- Nie czekamy na osobną akceptację wszystkich pozostałych komputerów.
- Pozostałe urządzenia weryfikują i przyjmują podpisaną zmianę po połączeniu.
- Przekaźnik transportowy nie ma tych uprawnień.

**Propozycja uprawnień członka:** podczas dołączania można nadać lub wyłączyć `can_invite`, domyślnie włączone. Zmiana tego uprawnienia wymaga ponownego parowania i potwierdzenia obu stron z aktualnie uprawnionym zatwierdzającym; nie jest lokalnym przełącznikiem, którym klient może sam podnieść swoje prawa. Zmiana jest nową podpisaną rewizją uprawnień tej tożsamości i nie może pozostawiać równolegle ważnych starych praw.

Klient bez `can_invite` nadal synchronizuje i przekazuje tekst jak każdy inny. Nie dostaje wspólnego sekretu pozwalającego obejść ograniczenie. Cofnięcie całego członkostwa w sytuacji utraty urządzenia nadal działa bez zgody usuwanego klienta. Przy scalaniu grup zachowujemy indywidualne uprawnienia; nie nadajemy ich wszystkim ponownie domyślnie. Szczegółowe prawa do usuwania innych członków i wystawiania uprawnień relay pozostają do doprecyzowania.

Jeżeli uprawniony D zatwierdzi dodanie E, A, B i C przyjmują poprawną zmianę bez kolejnych pytań. Oznacza to świadomą delegację: ufamy członkom z odpowiednimi prawami także w kwestii rozszerzania grupy.

„Potwierdzamy dokładny zestaw” odnosi się do konkretnej operacji. Nie odbiera uprawnionym członkom prawa do późniejszego zatwierdzenia następnych zmian.

### 8.2. Łączenie istniejących grup

- Interfejs pokazuje członków obu grup, również offline, i zestaw po połączeniu.
- Nazwa urządzenia jest etykietą; rozróżnianie tożsamości nie może opierać się wyłącznie na nazwie.
- Obie strony zatwierdzają ten sam wynik, związany z konkretnymi wcześniejszymi stanami grup.
- Manifest lub równoważny zapis musi zawierać możliwy do zweryfikowania dowód uprawnienia do zmiany po obu stronach.
- Zmiany członkostwa mogą być przekazywane przez inne węzły. Nie wymagają stale dostępnego administratora-serwera.
- Przed wymianą tekstu po ponownym połączeniu najpierw uzgadniamy stan członkostwa.
- Nowe urządzenie nie otrzymuje automatycznie wcześniejszego bufora tekstu; zaczyna od nowej sesji synchronizacji.
- Po scaleniu utrzymujemy zweryfikowane aliasy obu publicznych tożsamości, zamiast wymuszać natychmiastową wymianę wszystkich identyfikatorów.
- Członek offline może wrócić przez znaną wcześniej tożsamość i otrzymać dowód scalenia oraz aktualizacje członkostwa, zanim zacznie wymieniać schowek. Nie odrzucamy go wyłącznie dlatego, że zna dawny identyfikator.
- Stary alias nie przywraca cofniętych praw usuniętego urządzenia. Najpierw sprawdzamy aktualny dostęp i łańcuch zmian, nie tylko znajomość dawnej nazwy grupy.
- Istniejące autoryzacje na relayach mogą nadal odnosić się do dawnych aliasów. Dostęp nowym członkom wynika z ważnych delegacji i polityki operatora, nie z przekazania im klucza prywatnego dawnej grupy.

### 8.3. Konflikty

Równoległe, sprzeczne zmiany członkostwa nie są automatycznie scalane do sumy wszystkich urządzeń.

- Rewizje muszą odwoływać się do wcześniejszych stanów; sam numer wersji lub czas utworzenia nie wystarcza do rozstrzygnięcia konfliktu.
- Przy wykryciu rozbieżności nie poszerzamy po cichu dostępu.
- Synchronizacja przez granicę nieuzgodnionych stanów jest wstrzymana do rozstrzygnięcia.
- Użytkownik może anulować operację lub ponownie zatwierdzić pełny wynik według zasad obu stron.
- Przechowujemy informacje niezbędne do odrzucania cofniętych stanów i prób przywracania usuniętych uprawnień.

### 8.4. „Opuść istniejącą grupę i przyłącz się sam”

- Opcja jest dostępna wyłącznie dla urządzenia inicjującego parowanie.
- Może być użyta przy konflikcie albo świadomej zmianie decyzji zamiast łączenia całych grup.
- Odłącza tylko inicjujące urządzenie. Nie rozwiązuje jego dotychczasowej grupy i nie przenosi pozostałych członków.
- Odbiorca nie może zdalnie wybrać tej opcji za inicjującego ani rozłączyć jego grupy przy przyjmowaniu nowego członka.
- Wymagane jest osobne potwierdzenie konsekwencji: utraty starego członkostwa i dołączenia jedynie tego urządzenia.
- Przygotowanie i obustronne potwierdzenie nowego parowania powinno poprzedzać nieodwracalną zmianę lokalną.
- Nie obiecujemy atomowej operacji obejmującej dwie rozdzielone sieci. Zerwanie w trakcie finalizacji może wymagać ponowienia dołączenia; nie wolno po cichu odtwarzać starego członkostwa.
- Bufor i zdarzenia ze starej grupy nie przechodzą do nowej. Zastany lokalny schowek nie jest automatycznie publikowany nowej grupie.

### 8.5. Opuszczanie grupy

- Urządzenie może samodzielnie opuścić grupę; nie wymaga zgody pozostałych.
- Po potwierdzeniu natychmiast zatrzymuje wymianę tekstu z tą grupą i usuwa jej bufor tekstu.
- Jeśli jest to możliwe, rozsyła podpisaną informację o odejściu.
- Odejście offline jest lokalnie skuteczne od razu; powiadomienie pozostałych następuje później, kanałem kontrolnym i bez wznawiania schowka starej grupy.
- Pozostali członkowie nadal tworzą grupę. „Opuść grupę” nie oznacza „rozwiąż grupę wszystkim”.

### 8.6. Wyrzucanie urządzeń

- Aktualnie uprawniony członek może usunąć inne urządzenie po wyraźnym potwierdzeniu celu i konsekwencji.
- Zgoda usuwanego urządzenia nie jest wymagana; funkcja musi działać także, gdy jest ono offline lub utracone.
- Po przyjęciu zmiany klient zamyka połączenia z usuniętym urządzeniem oraz odrzuca jego dane i nieuprawnione zmiany członkostwa.
- Ponowne dołączenie wymaga nowej poprawnie zatwierdzonej operacji.
- Usunięcie jedynego mostu może przerwać bieżącą osiągalność części grupy; interfejs powinien o tym ostrzegać, gdy jest to wiadome.

Natychmiastowe globalne cofnięcie dostępu podczas podziału sieci nie jest możliwe. Urządzenia, które nie otrzymały informacji o usunięciu, mogą nadal ufać staremu stanowi do czasu aktualizacji. Nie da się również odebrać tekstu już wcześniej poznanego przez usunięty komputer.

## 9. Zdarzenia, kolejność i brak pętli

Zdarzenie zmiany schowka zawiera logicznie co najmniej:

- wersję protokołu;
- identyfikator grupy i kontekst członkostwa;
- identyfikator źródła i jednoznaczny identyfikator zdarzenia;
- dane sesji i licznik potrzebny do odrzucania powtórzeń;
- zegar logiczny potrzebny do rozstrzygania współbieżnych zmian;
- czas powstania i termin ważności;
- typ treści, jej długość i zawartość;
- podpis źródła obejmujący pola istotne dla bezpieczeństwa.

To model danych, nie ostateczny format przewodowy. Podpisany envelope ma jednoznaczne, kanoniczne kodowanie i jest niezmienny na całej trasie. Hash całego envelope identyfikuje jego konkretną postać; hash samego tekstu tego nie robi. Losowy identyfikator zdarzenia/licznik powoduje, że nowe Ctrl+C z identycznym tekstem jest inną wiadomością.

Zmienne nagłówki transportu, szyfrowanie danego połączenia i informacja „otrzymano od B” są warstwą zewnętrzną; nie przepisują autora ani nie zmieniają oryginalnego envelope. Bufory transportowe nie mogą ujawniać tekstu niezaufanym przekaźnikom.

- Odebranie tekstu i ustawienie systemowego schowka nie tworzy nowej lokalnej kopii.
- Wykorzystujemy identyfikatory zdarzeń oraz systemowe rozpoznawanie własnych zapisów.
- Nie opieramy całej deduplikacji na hashu tekstu: ponowne świadome skopiowanie tej samej wartości może być nowym zdarzeniem.
- Druga poprawnie uwierzytelniona kopia tego samego envelope, niezależnie od poprzedniego skoku, nie jest ponownie stosowana ani bez potrzeby rozsyłana. Może spowodować retransmisję zapamiętanego ACK, jeśli pierwsza odpowiedź zaginęła.
- Tego samego identyfikatora z inną treścią nie traktujemy jako zwykłego duplikatu: to konflikt/protokół niepoprawny. Nie pozwalamy też zatruć cache deduplikacji niezweryfikowanym envelope.
- Retry i przekazanie inną drogą zachowują tożsamość zdarzenia.
- Bufory, liczba prób, rozmiary ramek i struktury deduplikacji są ograniczone.
- Ochrona przed pętlami nie może zniknąć tylko dlatego, że wpis w krótkim cache został usunięty.

**Ustalone:** deterministyczny porządek oparty na zegarze Lamporta i identyfikatorze urządzenia jako rozstrzygnięciu remisu. Zegar logiczny nie zastępuje czasu używanego do TTL.

Przy równoczesnych kopiach wszystkie urządzenia po wymianie danych wybierają ten sam zwycięski stan. Nie gwarantujemy idealnej rzeczywistej chronologii operacji na odłączonych komputerach. Przy odbudowie połączenia najpierw porównujemy kandydatów, zamiast wykonywać serię wzajemnie nadpisujących się zaległych zapisów.

## 10. Krótkie przerwy i TTL

### 10.1. Zasada podstawowa

Konfigurowalny czas ważności wiadomości wynosi domyślnie **30 sekund od powstania zdarzenia**, nie od utraty ani odtworzenia połączenia.

- Długość samej przerwy nie decyduje o możliwości dostarczenia.
- Przy niezamierzonym rozłączeniu działająca aplikacja nadal obserwuje lokalne kopie i zachowuje najnowszy istotny stan przez jego TTL.
- Pozostała grupa zachowuje najnowszy istotny stan również dla czasowo nieosiągalnego członka.
- Nie odtwarzamy historii pośrednich wartości; nowszy stan zastępuje niepotrzebny starszy.
- Po ponownym połączeniu obie strony mogą dostarczyć swoje wciąż ważne zmiany, a konflikt rozstrzyga wspólny porządek zdarzeń.
- Przekazanie przez B, ponowienie i przełączenie przekaźnika nie rozpoczyna nowego TTL. Oryginalny czas i termin ważności pozostają w niezmiennym, podpisanym envelope.
- Wiadomość wygasła nie jest dalej przekazywana ani ustawiana w schowku, także jeśli jej transmisja rozpoczęła się przed terminem.
- Wygaśnięcie wiadomości nie czyści automatycznie schowka, do którego tekst już wcześniej prawidłowo trafił. TTL dotyczy dostarczenia, nie okresu przechowywania w systemowym schowku.

**Rekomendacja:** wspólny limit grupy; odbiorca może zastosować krótszy lokalny limit, ale węzeł pośredni nie może przedłużać ważności zdarzenia. Zmiana konfiguracji nie przywraca już wygasłych danych.

### 10.2. Przykłady przy TTL = 30 s

| Sytuacja | Oczekiwany wynik |
| --- | --- |
| A nie ma sieci przez 2 minuty; B kopiuje tekst 25 s przed powrotem A. | A może otrzymać i zastosować ten tekst po odzyskaniu połączenia, jeżeli zdąży przed upływem TTL i jest to zwycięski stan. |
| A nie ma sieci przez 2 minuty; A kopiuje tekst 22 s przed odzyskaniem połączenia. | A wysyła swoją ważną zmianę do grupy po ponownym uzgodnieniu połączenia. |
| Ostatnia kopia powstała 31 s przed powrotem połączenia. | Nie jest odtwarzana. |
| Wiadomość przechodzi przez kilka węzłów. | Obowiązuje jeden pierwotny termin ważności, nie 30 s na każdy skok. |
| Transfer 10 MB kończy się już po wygaśnięciu. | Nie ustawiamy przeterminowanej treści i nie rozsyłamy jej dalej. |
| A świadomie rozłącza się w aplikacji i wraca po 5 s. | Brak odtwarzania poprzedniego bufora w obie strony. |
| A wyłącza aplikację i uruchamia ją po 5 s. | Nowa sesja; brak odtwarzania poprzedniego bufora w obie strony. |
| A jest w Idle przez 10 minut; wiadomość powstała 25 s przed wyjściem z Idle. | Po wyjściu z Idle A może ustawić najnowszą właściwą zmianę, jeśli transfer i zastosowanie zdążą przed pierwotnym terminem ważności. |
| A wychodzi z Idle, a ostatnia wiadomość ma już 31 s. | Nie ustawia jej w schowku; pozostała zawartość lokalna nie jest z tego powodu kasowana ani publikowana. |

Przykłady z obiema stronami kopiującymi naraz nie oznaczają, że późniejsza sekunda czasu ściennego zawsze wygrywa. Zastosowanie ma wspólny porządek opisany w sekcji 9.

### 10.3. Przerwa niezamierzona a świadome wyłączenie

Nie można wnioskować o intencji wyłącznie z zerwanego TCP/QUIC. Tylko klient, który świadomie się rozłączył, wie, że zrobił to celowo. Pozostali traktują utratę kontaktu jednakowo i nie uzależniają bezpieczeństwa od odgadnięcia powodu.

Lokalny klient rozróżnia:

- utrata sieci, awaria drogi, zmiana interfejsu lub wybudzenie przy nadal działającej aplikacji: kontynuacja sesji z TTL;
- ręczne „rozłącz”, pauza synchronizacji, opuszczenie grupy, normalne zamknięcie aplikacji: koniec lokalnej sesji i usunięcie bufora tekstu;
- każdy ponowny start procesu, także po awarii: nowa sesja, bez przywracania tekstu z dysku.

Odcięcie Wi-Fi poza aplikacją nie daje pewnej informacji o intencji; traktujemy je jak utratę sieci. Do świadomego odłączenia służy akcja w aplikacji. Inne węzły mogą nadal zachowywać swój bufor przez zwykły TTL i próbować go dostarczyć; to powracający klient musi skutecznie odrzucić niechciane zaległości.

### 10.4. Nowa sesja i stabilizacja

- Po starcie lub świadomym ponownym dołączeniu najpierw ustanawiamy połączenia, weryfikujemy tożsamości i uzgadniamy członkostwo oraz metadane protokołu.
- Nie wystarczy sztywny sleep; stabilizacja oznacza zakończony handshake i gotową drogę wymiany.
- Dodatkowo klient stosuje lokalny okres wyciszenia zmian schowka długości obowiązującego TTL, domyślnie 30 s od ustanowienia nowej sesji. W tym czasie nie publikuje nowych ani zastanych kopii i nie stosuje otrzymanych treści do schowka. Nie kolejkuje ich do późniejszego odtworzenia.
- Okres wyciszenia służy wygaśnięciu starych buforów. Nie zastępuje handshake, kontroli dat envelope ani ochrony przed niepewnością zegarów. Szczegóły początku/końca okresu muszą uwzględniać dopuszczalny TTL grupy i niepewność czasu.
- Klient nie rozsyła zastanego schowka ani nie tworzy zdarzenia wyłącznie dlatego, że uruchomiono aplikację.
- Nie przyjmuje bufora zmian sprzed aktywacji swojej nowej sesji, nawet jeśli ich TTL jeszcze nie upłynął.
- Klient może jawnie ogłosić brak gotowości odbioru, aby ograniczyć zbędne transfery. Nie zakładamy jednak, że inni wiedzą o świadomym rozłączeniu ani że zawsze zdążyli odebrać taki komunikat. Lokalna blokada i filtr świeżości są obowiązkowe niezależnie od zachowania nadawców.
- Po osiągnięciu gotowości i zakończeniu wyciszenia publikowane są dopiero nowe lokalne kopie. Wartość zastana podczas przygotowania stanowi punkt odniesienia, nie zaległą zmianę do wysłania.
- Nie ma akcji „Wyślij bieżący schowek” ani podglądu jego treści. Aby ponowić przesłanie, użytkownik wykonuje nowe Ctrl+C po osiągnięciu gotowości.
- Krótkie ponowne zestawienie transportu w trwającej, nieprzerwanej lokalnie sesji nie uruchamia tego wyciszenia; nadal obowiązuje zwykłe odtwarzanie ważnych zmian według TTL.
- Samo wejście w Idle i wyjście z niego nie kończy sesji i nie uruchamia nowego wyciszenia. Dla Idle obowiązuje odtwarzanie najnowszej wciąż ważnej zmiany opisane w sekcji 13. Świadome rozłączenie lub restart w czasie Idle nadal tworzy nową sesję ze zwykłymi ograniczeniami.

### 10.5. Zegary i rzeczywisty wiek

Nie zakładamy idealnie zgodnych zegarów komputerów. Lokalny pomiar wieku musi uwzględniać także uśpienie, aby nie zatrzymywać TTL na czas zawieszenia systemu.

Przy handshake klient wymienia uwierzytelnione próbki czasu i ogłasza grupie obecność, identyfikator sesji oraz informacje czasowe. Obecność i zmiany stanu mogą być przekazywane dalej jako oryginalne podpisane wiadomości kontrolne, bez tworzenia nowych kopii tekstu.

Samo ogłoszenie „jestem online, mój zegar to X” nie wystarcza do oszacowania wieku: po drodze mogło wystąpić opóźnienie. Potrzebna jest wymiana żądanie–odpowiedź z pomiarem RTT, oszacowaniem przesunięcia i niepewności, oparta na sprawdzonych metodach. Nie przestawiamy użytkownikowi zegara systemowego. Dla niebezpośredniego źródła można wymieniać próbki end-to-end przez istniejącą trasę; nie ufamy bezterminowo czasowi zaczerpniętemu z dawnego ogłoszenia.

Protokół musi uwierzytelniać czas powstania/ważności i uwzględniać odchylenia zegarów oraz czas spędzony w buforach. Sam odbiór pakietu nie dowodzi jego świeżości. Gdy nie da się bezpiecznie ocenić wieku, pomijamy zaległe zdarzenie i pokazujemy problem zegara zamiast dostarczać potencjalnie stary tekst.

**Do doprecyzowania przed implementacją protokołu:** metoda szacowania różnic zegarów i niepewności pomiaru oraz sposób wyznaczania granicy nowej sesji. Testy TTL muszą obejmować odchylenia zegarów, opóźnienia i uśpienie; nie wolno sprowadzać tego do porównania dwóch niezweryfikowanych dat UTC.

## 11. Treść i limity

- Limit pojedynczego tekstu: **10 MB = 10 000 000 bajtów treści po zakodowaniu w UTF-8**, bez narzutu protokołu.
- Jest to limit bajtów, nie liczby znaków i nie 10 MiB.
- Przekroczenie limitu daje ciche, nieblokujące powiadomienie w UI lub systemowy dymek: zawartość jest zbyt duża do przesłania do grupy. Nie pokazujemy tekstu i nie ucinamy go po cichu. Powtarzające się zdarzenia nie powinny zalewać powiadomieniami.
- Zachowujemy białe znaki i treść; nie wykonujemy automatycznego trimowania ani normalizacji Unicode.
- Adaptery odpowiadają za konwersję do natywnego formatu tekstowego systemu. Nieobsługiwalne przypadki, np. znaki NUL przy ograniczeniach API, są pomijane jako nieprawidłowa treść, nie po cichu obcinane lub uszkadzane.
- Obrazy i pliki nie są przesyłane w pierwszej wersji. Nie zastępujemy ich pozornym tekstowym odpowiednikiem bez decyzji użytkownika.
- Walidujemy rozmiar przed dużą alokacją i ograniczamy łączną pamięć buforów, liczbę oczekujących zdarzeń oraz transfery współbieżne.
- Protokół ma wersjonowanie i oznaczenie typu treści, aby później dodać obrazy i pliki bez zmiany tożsamości grup i ponownego parowania. Nowe typy mogą wymagać osobnych limitów.

**Ustalone:** pustego schowka, pustej wartości tekstowej, treści nieobsługiwanego formatu i przekraczającej limit nie przesyłamy. Czyszczenie lokalnego schowka nie czyści schowków pozostałych komputerów. Nie pokazujemy powiadomień o nieprawidłowej treści poza wskazanym wyjątkiem przekroczenia rozmiaru. Błąd uprawnienia lub niedziałającego backendu nadal jest osobnym stanem diagnostycznym, nie „złym formatem”.

Tekst składający się z białych znaków nie jest pusty i nie jest automatycznie trimowany. Limit TTL ani wyczyszczenie hasła na źródle nie usuwa już dostarczonego tekstu na pozostałych komputerach.

## 12. Obsługa systemów i proponowana macierz Linuksa

### 12.1. Twarde wymagania platformowe

- Windows: natywne powiadomienia schowka i tekst Unicode.
- macOS: natywny NSPasteboard, obserwowanie changeCount i obsługa systemowych zgód na odczyt.
- Linux X11: natywna selekcja CLIPBOARD i powiadomienia XFixes.
- Linux Wayland: dostęp do schowka w tle, bez aktywnego okna klienta, również dla natywnych aplikacji Waylanda.
- Linux: PRIMARY, czyli zaznaczenie wklejane środkowym przyciskiem myszy, nie jest domyślnie synchronizowane.
- Proces klienta działa w sesji użytkownika, nie jako uprzywilejowany demon próbujący czytać schowki wszystkich sesji.

### Polityka minimalnych wersji

**Ustalone:** minimum stanowią sensowne wersje nadal objęte pełnym, aktywnym wsparciem producenta, nie wyłącznie łatkami bezpieczeństwa lub programem przedłużonych poprawek. Nie utrzymujemy wstecznej zgodności tylko dlatego, że system otrzymuje jeszcze security patche.

Dokładne wersje i architektury CPU ustalamy na podstawie oficjalnego cyklu życia przed rozpoczęciem implementacji i aktualizujemy przy wydaniach. Nie zakładamy, że numer wersji runnera CI sam definiuje wspierany produkt.

W Linuksie rozróżniamy wsparcie dystrybucji od wsparcia upstream konkretnej wersji pulpitu. X11 pozostaje twardym wymaganiem; jego test referencyjny dobieramy na aktywnie wspieranej dystrybucji, a nie usuwamy z zakresu dlatego, że najnowsze GNOME preferuje lub wymaga Waylanda. Gdy polityka producenta nie rozróżnia jasno pełnego wsparcia od security-only, dokumentujemy interpretację zamiast przyjmować ją milcząco.

### 12.2. Rekomendowany zakres pierwszego wydania

| Środowisko | Zakres |
| --- | --- |
| GNOME / X11 | Wymagane; odpowiada środowisku użytkownika. |
| Inne sesje X11, w tym KDE Plasma | Wspólny backend X11; testy niezależne od konkretnego menedżera okien. |
| GNOME / Wayland | Wymagane; osobny adapter, w razie potrzeby małe rozszerzenie GNOME Shell. |
| KDE Plasma 6 / Wayland | Wymagane; natywny data-control, zależnie od dostępnego protokołu. |
| Sway / Wayland | Wymagane; reprezentant środowisk wlroots i dobry cel testów headless. |
| Hyprland / Wayland | Dodatkowy zalecany cel testów; deklaracja pełnego wsparcia dopiero po weryfikacji. |
| Inne kompozytory Waylanda | Wykrywanie możliwości protokołu; wsparcie warunkowe, bez obietnicy dla każdego kompozytora. |

**Rekomendacja dla środowisk referencyjnych:** Ubuntu 24.04 LTS dla GNOME/X11 oraz GNOME/Wayland, Ubuntu 26.04 LTS dla nowszego GNOME/Wayland, a także środowisko z Plasma 6 i osobne z Sway. Konkretne wersje kompozytorów i GNOME Shell przypinamy w macierzy testów wydania, zamiast deklarować „każdy Linux”.

Użytkownik nie musi sam posiadać Waylanda, KDE ani drugiego środowiska do testów. Weryfikacja tych konfiguracji jest obowiązkiem projektu. Zainstalowanie biblioteki reklamującej obsługę Waylanda nie jest dowodem działania aplikacji.

### 12.3. Kolejność backendów i fallbacki

1. W sesji Wayland sprawdzamy natywny ext-data-control-v1.
2. Gdy go nie ma, sprawdzamy starszy wlr-data-control.
3. Jeśli kompozytor nie udostępnia odpowiedniego protokołu, używamy jawnego adaptera dla danego środowiska, np. rozszerzenia GNOME Shell.
4. W rzeczywistej sesji X11 korzystamy z backendu natywnego; xclip/xsel mogą być kontrolowanym fallbackiem, jeśli okaże się potrzebny.
5. Zewnętrzne narzędzia Waylanda, np. wl-copy/wl-paste, mogą być fallbackiem tam, gdzie mają wymagany dostęp; same nie obchodzą ograniczeń kompozytora.

Samo istnienie DISPLAY nie oznacza sesji X11: pod Waylandem może to być XWayland. Nie deklarujemy pełnego wsparcia Waylanda na podstawie działającego xclip. Widoczność schowka aplikacji X11 nie gwarantuje widoczności natywnych aplikacji Waylanda.

Jeśli do działania potrzebny jest adapter lub rozszerzenie, instalator i diagnostyka wyjaśniają to wprost. Bez niego stan brzmi „brak dostępu do schowka”, nie „synchronizacja działa”. Nie stosujemy obejść kradnących fokus ani migających niewidocznych okien jako podstawy wsparcia produkcyjnego.

Zewnętrzne narzędzia uruchamiamy z limitami czasu, bez interpretowania tekstu schowka przez powłokę. Adapter GNOME komunikuje się lokalnie z klientem, nie wystawia własnego publicznego portu sieciowego.

## 13. Prywatność i diagnostyka

- Brak historii schowka oraz zapisu tekstu na dysku, także do odtwarzania po restarcie.
- Brak treści schowka i kodów parowania w logach, raportach diagnostycznych i telemetrii.
- Zapisujemy konfigurację, tożsamości, stan członkostwa i niezbędne metadane ochrony przed powtórzeniami; zakaz zapisu tekstu nie oznacza zakazu trwałej konfiguracji.
- Nie filtrujemy haseł automatycznie. Ewentualne przyszłe wyłączenia mają być jawnym wyborem użytkownika.
- Aplikacja nie zarządza historią Windows, Universal Clipboard ani historią z innych programów.
- Inne synchronizatory mogą powodować dodatkową propagację lub pętle poza naszym protokołem; zalecamy nie uruchamiać równolegle kilku takich usług dla tego samego schowka.
- Szyfrowanie sieciowe nie zabezpiecza przed aplikacjami odczytującymi lokalny schowek na uprawnionym komputerze.

### Blokada sesji i Idle

**Ustalone:** Idle jest stanem aktywnego członka sieci, nie rozłączeniem ani odebraniem prawa do przekazywania.

- Po zablokowaniu sesji klient przechodzi w Idle. Połączenia, komunikacja kontrolna oraz odbieranie i przekazywanie wiadomości nadal działają.
- W Idle nie odczytuje ani nie ustawia własnego schowka i nie publikuje nowych lokalnych kopii. Lokalne zmiany z czasu Idle nie są odtwarzane jako nowe zdarzenia po odblokowaniu.
- Nadal pobiera potrzebną treść na podstawie ofert z hashem i przekazuje oryginalne wiadomości, ACK oraz informacje o topologii. Pozostali nie pomijają go przy dostarczaniu tylko dlatego, że jego lokalny schowek jest nieaktywny.
- Zachowuje w pamięci najnowszego właściwego kandydata do lokalnego zastosowania, według wspólnego porządku zdarzeń i w granicach pierwotnego TTL. To ograniczony bufor bieżącego stanu, nie kolejka historii ani zapis na dysku.
- Stan Idle jest jawnie rozgłaszany, o ile klient ma łączność. Może potwierdzić „odebrano/bufor Idle”, ale nie „ustawiono schowek”, dopóki rzeczywiście tego nie zrobi.
- Po wyjściu z Idle stosuje najnowszą właściwą wiadomość, jeżeli nadal jest ważna, uprawniona i nie została zastąpiona nowszą. Nie zaczyna nowego TTL i nie czeka kolejnych 30 s; pozostały czas wynika z oryginalnego envelope.
- Jeśli właściwy kandydat wygasł lub nie ma go w buforze, może pobrać nadal ważny najnowszy stan od innych węzłów. Nie odtwarza wygasłych ani wypartych wartości. Gdy brak ważnej zmiany, nie zmienia lokalnego schowka.
- Zastosowanie bufora po Idle jest lokalnym zapisem odebranego zdarzenia: nie tworzy nowego zdarzenia i nie uruchamia pętli rozsyłania. Może zakończyć się osobnym ACK „zastosowano”.
- Sam powrót z Idle nie publikuje zastanego lokalnego schowka. Aby przesłać własny tekst, użytkownik wykonuje nowe Ctrl+C po osiągnięciu gotowości.
- Świadome rozłączenie lub restart, także podczas blokady, ma pierwszeństwo przed regułą wznowienia Idle: obowiązuje nowa sesja z sekcji 10.4, bez odtwarzania dawnego bufora.

Idle nie zapewnia kryptograficznej niewidoczności treści: klient jest zaufanym członkiem i tekst może znajdować się w jego pamięci oraz buforze tranzytowym. UI odróżnia go od klienta bez schowka i od ślepego relayu.

## 14. Interfejs i stany

Klient działa w tle z ikoną w zasobniku lub pasku menu. Okno aplikacji służy do konfiguracji, nie musi pozostawać otwarte do synchronizacji.

Wymagane akcje:

- znajdź grupę po nazwie/fingerprincie i poproś o dołączenie przez wykrywanie lub ręczny adres;
- zaakceptuj / odrzuć parowanie i połączenie grup;
- opuść grupę;
- usuń urządzenie;
- tylko jako inicjujący: opuść dotychczasową grupę i dołącz sam;
- świadomie rozłącz / wstrzymaj i wznów synchronizację;
- ustaw TTL i przekaźniki;
- sprawdź backend schowka i powód problemu;
- podejrzyj aktualną topologię grupy: klientów, relaye, znane połączenia, dostępność i gotowość synchronizacji;
- sprawdź stan próby parowania, liczbę pozostałych prób, cooldown i blokadę;
- zobacz częściowe dostarczenie oraz brakujące lub niejednoznaczne ACK.

Nie tworzymy podglądu schowka ani akcji „Wyślij bieżący schowek”. Ręczne ponowienie wysyłania własnego tekstu wymaga nowego Ctrl+C po osiągnięciu gotowości, również dla identycznej treści. Nie wyklucza to automatycznego zastosowania nadal ważnej odebranej zmiany po Idle.

Rozróżniamy co najmniej: brak sieci, łączenie, uzgadnianie członkostwa, wyciszenie z odliczaniem, gotowość, Idle, klienta przekazującego bez schowka, pauzę, konflikt członkostwa, brak uprawnienia do schowka i nieobsługiwany backend.

### Główne statusy w podglądzie topologii

**Ustalone:** klienci w topologii mogą mieć główne statusy `Active`, `Idle` i `Away`.

Znaczenie statusów:

- `Active` — klient jest obecnie osiągalny i nie znajduje się w Idle. Gotowość lokalnego schowka, stabilizacja lub ręczna pauza są dodatkowymi informacjami, nie dorozumianym wynikiem dostarczenia.
- `Idle` — klient jest osiągalny i nadal przekazuje ruch, ale nie korzysta z lokalnego schowka; stosuje zasady bufora i TTL opisane w sekcji 13.
- `Away` — **ustalone:** klient nie odpowiada w przyjętym czasie i z perspektywy obserwującego nie ma aktualnie potwierdzonej osiągalności. Nie oznacza pewności, że urządzenie lub aplikacja są wyłączone, i nie mówi, czy rozłączenie było świadome.

Przy `Away` pokazujemy czas ostatniego kontaktu i ewentualnie ostatni znany stan. Klient może być Away dla jednej części podzielonej sieci i Active/Idle dla drugiej. Progi aktualności są szczegółem protokołu do dobrania i przetestowania.

Sama utrata bezpośredniego połączenia nie oznacza Away, jeśli klient nadal odpowiada inną drogą, przez innych członków lub relay.

Te trzy etykiety nie zastępują szczegółowych stanów synchronizacji. Błędy backendu, ręczna pauza, wyciszenie i konflikt członkostwa mają osobne oznaczenia; ręczna pauza nie staje się automatycznie Idle i nie zmienia swojej polityki odtwarzania. Dla relayów pokazujemy osiągalność i stan połączenia, nie aktywność użytkownika ani lokalnego schowka.

Status „połączono” nie oznacza „ustawiono schowek”. Potwierdzenia od odbiorców rozróżniają dostarczenie, buforowanie w Idle, zastosowanie, pominięcie jako starszego lub wygasłego i błąd API schowka. `HAVE` z negocjacji transferu nie zastępuje tych potwierdzeń. Interfejs może pokazywać drogę bezpośrednią, przez innego klienta albo przekaźnik, bez wymagania ręcznego zarządzania topologią.

Pełna topologia jest widoczna dopiero członkowi grupy. To lokalny, aktualizowany obraz wiedzy: odróżnia bezpośrednio sprawdzone połączenia od informacji przekazanych przez innych i pokazuje ich świeżość. Nie obiecuje idealnego globalnego obrazu w czasie podziału sieci. Brak świeżego heartbeat/ACK oznacza nieosiągalność z naszej perspektywy lub nieznany stan, nie pewność, że urządzenie jest wyłączone. Relaye są osobnymi węzłami infrastruktury, nie członkami listy odbiorców tekstu.

## 15. Rekomendowana architektura implementacji

- Rust i Tokio: rdzeń klienta, protokół i proces serwerowy.
- Iroh / QUIC / TLS 1.3: kandydat na transport, NAT traversal i szyfrowane przekaźniki.
- Tauri 2: lekki interfejs klienta; rdzeń sieci i schowka niezależny od webview.
- Osobne adaptery: Windows, macOS, X11, Wayland data-control i GNOME.
- Wspólny model protokołu z wersjonowaniem i przyszłymi typami treści.
- Lokalny kanał komunikacji GUI–rdzeń zabezpieczony przed nieuprawnionym sterowaniem.
- Tryb relay możliwy do uruchomienia bez zbudowanego lub zainstalowanego GUI.

Biblioteka transportowa nie zastępuje zasad parowania, członkostwa, TTL, rozwiązywania konfliktów i braku pętli. Przed ostatecznym wyborem transportu należy sprawdzić możliwość uruchomienia własnego przekaźnika w tym samym produkcie i rzeczywiste zachowanie przy blokadzie UDP oraz awarii relayów.

Kolejność prac: najpierw prototypy dostępu do schowka i testy Linux/Wayland, następnie transport i protokół, a dopiero później pełny interfejs. Największego ryzyka platformowego nie odkładamy na koniec.

## 16. Kryteria akceptacji i plan weryfikacji

Poniższa lista to plan wymaganych testów, nie wyniki już przeprowadzonych testów.

### Publiczne repozytorium i obowiązkowe testy wszystkich platform

- **Ustalone:** repozytorium projektu będzie publiczne.
- **Ustalone:** automatyczne testy obejmują wszystkie deklarowane wspierane platformy: Windows, macOS i Linux, w tym X11 oraz Wayland. Nie ograniczamy CI do Linuksa ani do samej kompilacji na pozostałych systemach.
- Planowana infrastruktura: GitHub Actions z natywnymi runnerami Windows, macOS i Linux oraz dodatkowymi środowiskami kontenerowymi lub VM tam, gdzie są potrzebne.
- Runnery Windows i macOS korzystają ze środowisk dostarczanych przez operatora CI; nie zakładamy konieczności zakupu własnego Maca ani osobnych lokalnych licencji Windows do podstawowych zadań CI.
- Według zasad GitHub Actions zweryfikowanych przy sporządzaniu ustaleń standardowe hostowane runnery dla publicznego repozytorium są bezpłatne. Nie oznacza to bezpłatności większych runnerów, dowolnej dodatkowej infrastruktury ani niezmienności przyszłego cennika.
- Zapisanie tych ustaleń nie oznacza utworzenia repozytorium ani publikacji kodu; to osobna czynność.

### Poziomy testów i środowiska

| Zakres | Środowisko | Wymaganie |
| --- | --- | --- |
| Kompilacja, testy jednostkowe, kryptografia i protokół | Natywne runnery Windows, macOS i Linux | Obowiązkowe na wszystkich wspieranych systemach. |
| Adapter schowka Windows | Runner Windows z odpowiednią sesją i uprawnieniami | Rzeczywisty zapis i odczyt przez niezależne procesy, powiadomienia i rozpoznawanie własnych zapisów. |
| Adapter schowka macOS | Runner macOS z odpowiednią sesją i zgodami | Rzeczywisty NSPasteboard, obserwowanie zmian i obsługa odmowy dostępu. |
| X11 | Docker + Xvfb oraz referencyjna sesja GNOME/X11 | Weryfikacja selekcji CLIPBOARD, powiadomień i własności schowka. |
| Sway / Wayland | Docker z kompozytorem headless | Rzeczywisty backend Waylanda bez wymagania fokusu klienta. |
| KDE / Wayland | KWin z wirtualnym wyjściem i renderowaniem programowym, w kontenerze lub VM | Zgodność z drugim kompozytorem, nie tylko środowiskiem wlroots. |
| GNOME / Wayland | Automatyzowana VM z pełną sesją GNOME i wymaganym adapterem | Integracja z GNOME Shell i kopiowanie między aplikacjami. Kontener jest dopuszczalny, jeżeli zapewnia reprezentatywną sesję. |
| Topologia, przerwy i przekaźnik | Docker Compose z izolowanymi sieciami i klientami | Dostarczanie wieloskokowe, awarie, TTL, brak pętli i tryb bez GUI. |

Każdy testowany klient ma oddzielny schowek, serwer graficzny/kompozytor i katalog sesji. Nie podłączamy testów do schowka hosta użytkownika. Zapis przez niezależny program źródłowy i odczyt przez niezależny program docelowy mają potwierdzać treść; sam log klienta „wysłano” nie wystarcza.

Topologie wymuszamy przez izolowane sieci. Opóźnienia i utratę pakietów można wprowadzać przez netem z minimalnymi uprawnieniami wyłącznie w odpowiednich kontenerach testowych. Odchylenia zegarów badamy z kontrolowanym zegarem w logice aplikacji, nie przez przestawianie współdzielonego zegara hosta Dockera.

### Możliwości runnerów i warunki deklarowania wsparcia

- Przed oparciem testów schowka na danym runnerze wykonujemy prototyp sprawdzający sesję graficzną, powiadomienia, uprawnienia i zachowanie niezależnych aplikacji.
- Dostępność obrazu Windows/macOS ani poprawna kompilacja nie dowodzą jeszcze działania schowka. Wynik z Windows Server nie zastępuje automatycznie testu docelowej wersji desktopowego Windows.
- Jeżeli runner hostowany nie zapewnia potrzebnej sesji, dobieramy odpowiednią VM lub runner dedykowany. Nie zastępujemy obowiązkowego testu schowka samym mockiem ani cichym pominięciem.
- VM dla GNOME wymaga runnera z działającą i wspieraną wirtualizacją; nie zakładamy obsługi zagnieżdżonych maszyn przez dowolny hosting CI.
- Blokowanie sesji, rzeczywiste uśpienie/wybudzenie, systemowe zgody i różnice wersji wymagają osobno dobranego środowiska. Luki w pokryciu są jawne i nie pozwalają ogłaszać pełnej weryfikacji danego zachowania.
- Szybka macierz wszystkich systemów działa dla zmian kodu i pull requestów. Cięższe testy integracyjne wszystkich wspieranych środowisk mogą działać cyklicznie i obowiązkowo przed wydaniem; istotna zmiana backendu wymaga ich uruchomienia przed uznaniem jej za gotową.
- Testy używają danych syntetycznych i jednorazowych tożsamości. Publiczne logi i artefakty nie zawierają prawdziwych schowków, sekretów ani kodów parowania. Sekrety CI nie są udostępniane niezaufanemu kodowi z forków.

### Schowek i platformy

- [ ] CI kompiluje i uruchamia testy na Windows, macOS i Linux.
- [ ] Rzeczywiste testy adapterów schowka działają na każdej wspieranej platformie; brak sesji GUI lub uprawnienia nie jest raportowany jako sukces testu.
- [ ] Windows, macOS i Linux wymieniają tekst w obie strony.
- [ ] X11: automatyczne testy pod Xvfb i test w rzeczywistej sesji GNOME/X11.
- [ ] Wayland: testy z rzeczywistymi kompozytorami GNOME, KWin i Sway w maszynach wirtualnych, sesjach zagnieżdżonych lub odpowiednich trybach headless.
- [ ] Dwie niezależne aplikacje źródłowa/docelowa potwierdzają kopiowanie i wklejanie; sam odczyt przez nasz backend nie wystarcza.
- [ ] Wayland: kopiowanie z aplikacji natywnej i XWayland oraz wklejanie do obu, gdy nasz klient nie ma fokusu.
- [ ] Po zamknięciu aplikacji źródłowej lub zmianie właściciela selekcji tekst pozostaje dostępny zgodnie z przyjętym zachowaniem backendu.
- [ ] Brak protokołu, rozszerzenia lub zgody daje właściwy stan diagnostyczny.
- [ ] Tekst Unicode, wielowierszowy, 10 MB i przekroczenie limitu zachowują się zgodnie ze specyfikacją.
- [ ] Pusty schowek i zły format nie są rozsyłane ani sygnalizowane użytkownikowi; przekroczenie limitu daje jedno ciche, nieblokujące powiadomienie bez treści schowka.
- [ ] Blokada sesji włącza Idle: brak odczytu/zapisu lokalnego schowka, ale nadal działa odbiór i przekazywanie. Po odblokowaniu najnowsza właściwa zmiana może zostać zastosowana tylko w ramach pierwotnego TTL.
- [ ] Nie ma podglądu treści ani akcji wysyłania zastanego schowka; nowe Ctrl+C z tą samą treścią po osiągnięciu gotowości jest nowym zdarzeniem.
- [ ] Macierz wydania spełnia politykę pełnego aktywnego wsparcia producentów; wersje security-only nie stają się minimum przez przypadek.

### Sieć i bezpieczeństwo

- [ ] A przekazuje tekst C i D wyłącznie przez B; brak bezpośrednich połączeń A–C i A–D nie blokuje działania.
- [ ] W łańcuchu A–B–C–D–E awaria C daje częściowe, a nie pełne potwierdzenie; brakujące ACK D/E pozostają widoczne u A, analogicznie w drugiej części sieci.
- [ ] Istniejąca alternatywna droga, np. A–D, przejmuje ruch po utracie B bez ręcznej zmiany topologii lub ponownego parowania.
- [ ] C weryfikuje źródło A i otrzymuje niezmienny envelope, nawet gdy poprzednim skokiem był B. ACK C nie może zostać zastąpiony deklaracją B.
- [ ] Test cyklicznej topologii i wielu dróg: brak pętli i wielokrotnego stosowania zdarzeń.
- [ ] Identyczny envelope otrzymany różnymi drogami jest deduplikowany; retransmisja po utracie ACK może otrzymać ponowny ACK bez ponownego ustawiania schowka.
- [ ] Nagłówek z hashem prowadzi do HAVE albo WANT; pełna treść nie jest przesyłana zbędnie każdemu, kto już obsłużył wiadomość.
- [ ] HAVE nie jest ACK zastosowania ani deklaracją możliwości udostępnienia treści. Częściowy lub uszkodzony transfer nie staje się poprawną wiadomością w cache.
- [ ] Równoległe oferty tego samego hasha nie powodują niekontrolowanego pobierania wielu pełnych kopii; awaria wybranego dostawcy pozwala przejść do alternatywy bez odnowienia TTL.
- [ ] Ten sam tekst w dwóch nowych zdarzeniach nie jest błędnie deduplikowany. Ten sam identyfikator z podmienioną treścią ani niezweryfikowane dane nie zatruwają cache.
- [ ] Awaria jednego klienta lub przekaźnika uruchamia alternatywną dostępną drogę.
- [ ] Działanie przy zablokowanym multicast, różnych sieciach, NAT i przejściu na przekaźnik.
- [ ] Ręczne IPv4/IPv6, zmiana IP, restart i wybudzenie nie wymagają ponownego parowania znanych urządzeń.
- [ ] Tryb relay działa na Linuxie bez środowiska graficznego i nie może odczytać treści schowka.
- [ ] Klient i relay działają jednocześnie na jednej maszynie na różnych domyślnych portach; relay obsługuje izolowane grupy bez członkostwa w nich.
- [ ] Zaufany klient bez schowka, jeśli dostępny, przekazuje tylko jako członek swojej grupy i nie podszywa się pod ślepy relay ani odbiorcę z ustawionym schowkiem.
- [ ] Bez ręcznej konfiguracji nie ma kontaktu z publicznymi relayami, w tym domyślnymi serwerami dostawcy transportu. LAN discovery nadal działa.
- [ ] Zmieniony klucz znanego relayu wymaga potwierdzenia; samo ponowne ogłoszenie w LAN go nie omija.
- [ ] Błędny kod, brak jednego potwierdzenia, podmiana klucza i powtórzenie starej sesji nie dają członkostwa.
- [ ] Poprawny aktywny kod podany przez innego klienta lub dla innego żądania nie zatwierdza dołączenia.
- [ ] 3 błędne kody kończą sesję i uruchamiają 60 s cooldownu; 3 nieudane sesje uruchamiają 60 min blokady. Zmiana trasy nie resetuje limitu, a UI pokazuje czas i przyczynę.
- [ ] Usunięte urządzenie jest odrzucane po przyjęciu zmiany; stare manifesty nie przywracają dostępu.

### Członkostwo i sesje

- [ ] Dodanie przez D urządzenia E nie wymaga zgody A, B i C, ale wymaga poprawnej autoryzacji obu stron operacji.
- [ ] Na liście wykrywania UI pokazuje grupę, nazwę i fingerprint bez pełnej listy klientów i wewnętrznej topologii; po dołączeniu dostępny jest aktualizowany widok klientów i relayów. Podgląd konsekwencji podczas uwierzytelnionego parowania respektuje zatwierdzoną politykę ujawniania listy.
- [ ] Topologia pokazuje Active/Idle/Away oraz dodatkowe problemy i gotowość synchronizacji. Away nie jest utożsamiany z wyłączonym procesem, świadomym rozłączeniem ani utratą członkostwa.
- [ ] Wybór obsługującego prośbę odbywa się wewnątrz grupy; wnioskodawca nie otrzymuje listy zgłaszających się członków, tylko jedną propozycję sesji z konkretnym partnerem.
- [ ] Równoległe przyjęcie jednej prośby przez kilku członków nie tworzy kilku niezależnie ważnych sesji/kodów dla tego samego dołączenia.
- [ ] Jeżeli przyjmiemy can_invite, jego brak nie blokuje synchronizacji ani przekazywania, ale blokuje zatwierdzanie nowych członków. Zmiana wymaga ponownego parowania, nie lokalnego przełącznika.
- [ ] Łączenie grup pokazuje pełne listy, w tym członków offline.
- [ ] Po scaleniu członek offline wraca przez dawną tożsamość i weryfikuje aktualizacje bez utraty członkostwa tylko z powodu starego aliasu; usunięty członek nie odzyskuje praw tą drogą.
- [ ] Zachowanie aliasów i autoryzacji relayów po scaleniu nie wymaga kopiowania wspólnego klucza prywatnego ani nie omija polityki dostępu operatora.
- [ ] Konflikty członkostwa nie tworzą automatycznie sumy grup.
- [ ] „Opuść grupę i dołącz sam” jest dostępne wyłącznie inicjującemu i nie rozwiązuje starej grupy pozostałym.
- [ ] Opuszczenie offline i wyrzucenie offline działają z uwzględnieniem ograniczeń propagacji informacji.
- [ ] Zmiana grupy nie przenosi do nowej grupy starego bufora ani zastanego schowka.
- [ ] Nieprzewidziana przerwa 2 min + kopia sprzed 25 s lub 22 s zachowuje się zgodnie z TTL.
- [ ] TTL nie odnawia się na kolejnych skokach i retry; obejmuje uśpienie i czas transferu.
- [ ] Odchylenia zegarów nie powodują bezwarunkowego odtwarzania starej treści.
- [ ] Ręczna pauza, rozłączenie i restart nie odtwarzają bufora w żadną stronę.
- [ ] Tylko lokalny klient rozpoznaje świadome odłączenie; prawidłowo odrzuca zaległości i wycisza nową sesję także wtedy, gdy inni traktują zdarzenie jak zwykłą utratę sieci.
- [ ] Wyciszenie nowej sesji nie kolejkuje zmian do późniejszego odtworzenia; zwykły reconnect w trwającej sesji i wyjście z Idle zachowują mechanizm pierwotnego TTL, bez nowego wyciszenia.
- [ ] W A–B–C klient B w Idle nadal przekazuje wiadomości i ACK; jego własny schowek nie jest ustawiany, a UI pokazuje odrębny stan buforowania.
- [ ] Przy TTL 30 s wyjście z Idle z kandydatem sprzed 25 s pozwala go zastosować w pozostałym czasie; kandydat sprzed 31 s jest pomijany. Nie ma nowego 30-sekundowego TTL ani oczekiwania po odblokowaniu.
- [ ] Zastosowanie po Idle nie tworzy nowego zdarzenia, nie publikuje lokalnego zastanego tekstu i nie odtwarza całej historii pośrednich kopii.
- [ ] Restart lub świadome rozłączenie w czasie Idle nie pozwala ominąć zasad nowej sesji i odtworzyć starego bufora.
- [ ] Równoczesne kopie po odbudowie połączenia kończą się tym samym stanem na wszystkich osiągalnych klientach.

Przed deklaracją wsparcia publikujemy konkretne przetestowane wersje systemów, kompozytorów i adapterów. Nie przerzucamy obowiązku testowania Waylanda na użytkownika pracującego na GNOME/X11.

## 17. Decyzje pozostające do doprecyzowania

### 17.1. Decyzje produktowe do zatwierdzenia przed finalizacją protokołu

Podstawowe działanie jest ustalone; te decyzje nie blokują prototypów backendów schowka i testowego transportu. Wymagają jednak jawnego wyboru przed utrwaleniem protokołu i modelu uprawnień. Poniżej są propozycje, nie nowe zatwierdzone wymagania.

1. **Tożsamości grup po scaleniu.** Rekomendujemy trwałe publiczne identyfikatory i aliasy obu grup, podpisane dowody zmian i indywidualne klucze urządzeń, bez kopiowania wspólnego prywatnego klucza grupy.
2. **Uprawnienia administracyjne.** Trzeba zatwierdzić can_invite oraz ustalić prawo do usuwania innych. Rekomendujemy prosty wariant: domyślnie członek może dodawać i usuwać innych, a opcjonalny ograniczony członek nie ma żadnego z tych praw; zmiana przez ponowne parowanie. Jeśli uprawnienie obejmuje oba działania, jego nazwa w UI i protokole musi opisywać zarządzanie członkostwem, nie sugerować wyłącznie zapraszania. Samo istniejące określenie can_invite nie nadaje po cichu prawa do wyrzucania.
3. **Zgoda i prywatność przy dołączaniu.** Rekomendujemy obie strony inicjacji, jednego przedstawianego partnera i brak publicznej listy kandydatów; świadome odrzucenie kończy prośbę. Pełną listę potrzebną do zatwierdzenia scalenia pokazujemy dopiero w uwierzytelnionej sesji, przed ostateczną zgodą.
4. **Zakres konfiguracji publicznego relayu.** Rekomendujemy, aby ręczne dodanie adresu i fingerprintu przez uprawnionego członka mogło zatwierdzać podpisaną konfigurację dla całej grupy, bez przepisywania jej osobno na każdym komputerze. Nie jest to automatyczne wyszukiwanie publicznych serwerów ani zgoda na zmieniony klucz; nowe przypięcie wymaga jawnego potwierdzenia. Uprawnienie do tej operacji trzeba określić osobno.
5. **Ważność i rozliczanie sesji kodu.** Proponujemy kod ważny 120 s. Zakończenie sesji po co najmniej jednej błędnej próbie nie powinno omijać licznika nieudanych sesji przez anulowanie po drugim błędzie. Anulowanie bez błędnej próby lub sama awaria transportu nie są automatycznie zgadywaniem kodu, lecz nadal podlegają limitom nowych żądań. Dokładny reset liczników i przedział zliczania pozostają do ustalenia.

**Ustalone:** Away z sekcji 14 oznacza brak odpowiedzi i potwierdzonej osiągalności z naszej perspektywy, nie „na pewno wyłączony”. Nie wprowadzamy dodatkowego trybu schowka pod tą nazwą bez osobnej decyzji.

### 17.2. Szczegóły techniczne do dopracowania przy prototypowaniu

Nie wymagają wszystkich decyzji na początku, ale muszą zostać rozstrzygnięte i sprawdzone przed odpowiednią częścią implementacji produkcyjnej:

1. Dokładne wersje i architektury CPU według ustalonej polityki pełnego aktywnego wsparcia oraz referencyjne środowiska Linux; nie wracamy do wspierania systemów security-only.
2. Ostateczny wybór transportu, format wiadomości i sposób uruchamiania przekaźnika w tym samym programie.
3. Szczegóły uwierzytelniania świeżości wiadomości, pomiaru RTT/odchyłek zegarów, granicy sesji i wyciszenia; ogłoszenie zegara przy wejściu jest elementem flow, nie kompletnym rozwiązaniem synchronizacji czasu.
4. Formalne reguły autoryzacji manifestów, publicznych tożsamości i aliasów po scaleniu, wykrywania rozgałęzień i rozstrzygania konfliktów bez przywracania cofniętych uprawnień. Rekomendowane rozwiązanie nie kopiuje wspólnego prywatnego klucza grupy.
5. Wewnętrzne rozstrzyganie zgłoszeń do obsługi jednej prośby bez wysyłania listy kandydatów na zewnątrz, zachowanie po odrzuceniu przez jednego członka, możliwość inicjowania zaproszenia przez obecnego członka oraz wyjątek na pokazanie dokładnej listy podczas uwierzytelnionego potwierdzania, przed finalizacją członkostwa.
6. Zatwierdzenie modelu can_invite, zmiany praw przez ponowne parowanie oraz uprawnień do usuwania innych i wystawiania delegacji relay.
7. Termin ważności kodu, definicja nieudanej sesji poza wyczerpaniem prób, reset liczników i propagacja limitów. Ustalone są 3 próby, cooldown 60 s oraz blokada 60 min po 3 nieudanych sesjach.
8. Szczegóły korzystania z relayów: delegacje dostępu, współdzielenie ręcznie dodanej konfiguracji publicznego relayu, różne domyślne porty i polityka operatora przy scalaniu grup. Publiczne relaye wyłącznie ręczne; automatyczne wykrywanie dopuszczamy w LAN.
9. Dokładne obrazy runnerów CI, dostępność sesji GUI na Windows/macOS oraz infrastruktura VM dla pełnych testów GNOME i zachowań systemowych. Publiczny charakter repozytorium i obowiązek testowania wszystkich wspieranych platform są już ustalone.
10. Szczegóły stanów ACK przy buforowaniu Idle, późniejszym zastosowaniu i wygaśnięciu oraz format ofert HAVE/WANT. Ustalone: Idle nadal przekazuje ruch, przechowuje najnowszego ważnego kandydata i może go zastosować po wyjściu, bez resetowania TTL ani nowego wyciszenia. HAVE nie zastępuje ACK ustawienia schowka.
11. Parametry topologii, limitów połączeń i transferów, kompletności ACK oraz świeżości widoku UI. Brak pełnego ACK nie może być ukrywany przez sukces pierwszego skoku.

## 18. Źródła techniczne

- [Iroh — szyfrowane przekaźniki i ich ograniczenia](https://docs.iroh.computer/concepts/relays)
- [Iroh — tożsamości i adresowanie endpointów](https://docs.iroh.computer/concepts/endpoints)
- [RFC 9382 — SPAKE2](https://www.rfc-editor.org/rfc/rfc9382.html)
- [Wayland — ext-data-control-v1 i tabela obsługi kompozytorów](https://wayland.app/protocols/ext-data-control-v1)
- [GNOME Shell — API schowka](https://gnome.pages.gitlab.gnome.org/gnome-shell/st/class.Clipboard.html)
- [wl-clipboard — działanie i ograniczenia](https://man.archlinux.org/man/wl-clipboard.1.en)
- [Windows — AddClipboardFormatListener](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-addclipboardformatlistener)
- [macOS — NSPasteboard.changeCount](https://developer.apple.com/documentation/appkit/nspasteboard/changecount)
- [macOS — uprawnienia dostępu do schowka](https://developer.apple.com/documentation/appkit/nspasteboard/accessbehavior-swift.enum)
- [GitHub Actions — hostowane runnery Windows, macOS i Linux](https://docs.github.com/en/actions/using-github-hosted-runners/about-github-hosted-runners)
- [GitHub Actions — zasady rozliczania i publiczne repozytoria](https://docs.github.com/en/billing/managing-billing-for-your-products/managing-billing-for-github-actions/about-billing-for-github-actions)
