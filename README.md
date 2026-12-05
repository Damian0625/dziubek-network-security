# Dziubek Network Security Portable

Dziubek Software — aplikacja diagnostyczna Windows 10/11 x64, bez Mango. Zatwierdzony interfejs z kaczką.

## Stan projektu
Wersja rozwojowa 0.9 została przygotowana poza repozytorium. Import pełnego kodu źródłowego i zasobów graficznych pozostaje do wykonania. Nie jest to wydanie finalne.

## Kompilacja
Workflow Windows portable uruchamia testy Go, kontrolę JavaScript i buduje paczkę ZIP po wgraniu katalogu `source/` oraz plików pakowania. Zewnętrzny TShark i sterownik Npcap wymagają osobnej weryfikacji. Fizyczny adapter ALFA AWUS036NHA nie jest dostępny na hostowanym runnerze.

Program służy do diagnostyki własnych urządzeń i autoryzowanych sieci. Nie publikujemy danych przechwyconych z sieci, haseł ani prywatnych konfiguracji.
