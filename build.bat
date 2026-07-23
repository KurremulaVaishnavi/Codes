@echo off
echo Building Rules-Based Malware Detection Engine in C...

if exist "tools\tcc\tcc.exe" (
    echo Using Tiny C Compiler ^(tcc^)...
    "tools\tcc\tcc.exe" -Isrc src/main.c src/rules.c src/evaluator.c src/matcher.c src/dir_walk.c -o malware_scanner.exe
    goto check_build
)

where gcc >nul 2>nul
if %ERRORLEVEL% == 0 (
    echo Using GCC Compiler...
    gcc -Wall -Wextra -O2 -Isrc src/main.c src/rules.c src/evaluator.c src/matcher.c src/dir_walk.c -o malware_scanner.exe
    goto check_build
)

where clang >nul 2>nul
if %ERRORLEVEL% == 0 (
    echo Using Clang Compiler...
    clang -Wall -Wextra -O2 -Isrc src/main.c src/rules.c src/evaluator.c src/matcher.c src/dir_walk.c -o malware_scanner.exe
    goto check_build
)

where cl >nul 2>nul
if %ERRORLEVEL% == 0 (
    echo Using MSVC Compiler...
    cl /Isrc /O2 src/main.c src/rules.c src/evaluator.c src/matcher.c src/dir_walk.c /Femalware_scanner.exe
    goto check_build
)

echo error: No C compiler (tcc, gcc, clang, or cl) found on system.
exit /b 1

:check_build
if exist malware_scanner.exe (
    echo [SUCCESS] malware_scanner.exe built successfully!
) else (
    echo [ERROR] Compilation failed.
)
