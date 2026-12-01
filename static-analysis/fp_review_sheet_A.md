# 오탐 검증 표본 16건 교차 검토지 (팀원 A용, #18)

> 2026-11-30 · 팀원 B가 준비함. 이 검토지에는 B나 에이전트의 판정이 들어 있지 않음.
> 판정을 마칠 때까지 아래 파일은 열지 않음: `static-analysis/results/fp_holdout.csv`의 `human_*`·`agent_*` 열, `results/fp_holdout_team.csv`, `results/fp_holdout_guide.csv`, `docs/정적분석_결과.md` 5.2~5.3절.
> 이유: 서로 보지 않고 판정해야 일치 여부가 독립 확인이 됨(`docs/B_판정기록.md` J16-6).

## 하는 일

- 표본 16건마다 두 칸을 채움
  - **T-01:** `결함`(코드에 실제 약점이 있음) · `오탐`(약점이 없는데 도구가 지적함) · `편차`(규칙 위반이지만 편차 대장에 사유를 적어 허용한 것) 중 하나
  - **유형:** 코드북 v1(`static-analysis/fp_codebook.md`)의 유형 하나 — 위험 함수 이름 기반 / 값 범위 추론 한계 / 선언 모양 기반 / 다른 약점이 관련 CWE로 묶임 / 판단 못 함
- 겹칠 때 보는 순서: ① 지적이 코드상 맞는가(맞으면 '다른 약점이 관련 CWE로 묶임') → ② 지적 줄이 선언인가 → ③ 메시지에 값·조건이 나오는가 → ④ 함수 이름만 문제 삼는가
- 관점: 케이스가 다루는 CWE 약점이 실제로 있는지를 봄. 함수 사용 자체를 금지하는 코딩 규칙 위반은 이유 칸에만 적음
- 각 절의 코드는 고친 구역(good)임. 결함 구역(bad)과 비교하려면 `static-analysis/_juliet/`의 원본(Juliet C/C++ 1.3, NIST SARD, 공개 자료)을 봄. 저장소에 원본이 없으면 B에게 요청
- 끝나면 빠른 입력표를 이슈 #18 댓글로 붙여 주면 B가 `human_*` 열로 옮기고 미리 정한 비교(J16-4: 일치 건수, 교차표, 기준선)를 함
- 보고 방식(J16-14): 이 검토지로 낸 판정(합의 전)이 주 결과임. 불일치 건을 함께 이야기해 합의하면 합의 후 값을 따로 적고, 끝까지 합의하지 못한 건도 빼지 않고 '미합의'로 남김

## 빠른 입력표

여기만 채우셔도 됩니다(아래 코드는 참고용).

| 번호 | 도구 · 검사 | T-01 | 유형 | 이유(한 줄) |
|---|---|---|---|---|
| 1 | clang-tidy · `clang-analyzer-security.insecureAPI.strcpy` |  |  |  |
| 2 | clang-tidy · `bugprone-suspicious-realloc-usage` |  |  |  |
| 3 | clang-tidy · `clang-analyzer-security.insecureAPI.strcpy` |  |  |  |
| 4 | clang-tidy · `clang-analyzer-security.insecureAPI.strcpy` |  |  |  |
| 5 | clang-tidy · `cert-err33-c` |  |  |  |
| 6 | clang-tidy · `clang-analyzer-security.insecureAPI.strcpy` |  |  |  |
| 7 | clang-tidy · `clang-analyzer-cplusplus.PlacementNew` |  |  |  |
| 8 | clang-tidy · `cert-env33-c` |  |  |  |
| 9 | flawfinder · `strcat` |  |  |  |
| 10 | flawfinder · `strncat` |  |  |  |
| 11 | flawfinder · `strlen` |  |  |  |
| 12 | flawfinder · `wcscat` |  |  |  |
| 13 | flawfinder · `strcat` |  |  |  |
| 14 | flawfinder · `wcsncpy` |  |  |  |
| 15 | flawfinder · `wprintf` |  |  |  |
| 16 | flawfinder · `strncpy` |  |  |  |

- 판정한 사람: 
- 판정한 날짜: 

## 1. clang-tidy `clang-analyzer-security.insecureAPI.strcpy` — 케이스 CWE-124 (하위)

- 파일 `CWE124_Buffer_Underwrite__new_char_cpy_01.cpp` 70행 (구역: good)
- 도구 메시지: Call to function 'strcpy' is insecure as it does not provide bounding of the memory buffer. Replace unbounded copy functions with analogous functions that support length arguments such as 'strlcpy'. CWE-119
- 지적에 붙은 CWE: 120, 676

```c
   54 static void goodG2B()
   55 {
   56     char * data;
   57     data = NULL;
   58     {
   59         char * dataBuffer = new char[100];
   60         memset(dataBuffer, 'A', 100-1);
   61         dataBuffer[100-1] = '\0';
   62         /* FIX: Set data pointer to the allocated memory buffer */
   63         data = dataBuffer;
   64     }
   65     {
   66         char source[100];
   67         memset(source, 'C', 100-1); /* fill with 'C's */
   68         source[100-1] = '\0'; /* null terminate */
   69         /* POTENTIAL FLAW: Possibly copying data to memory before the destination buffer */
>  70         strcpy(data, source);
   71         printLine(data);
   72         /* INCIDENTAL CWE-401: Memory Leak - data may not point to location
   73          * returned by new [] so can't safely call delete [] on it */
   74     }
   75 }
```

## 2. clang-tidy `bugprone-suspicious-realloc-usage` — 케이스 CWE-401 (하위)

- 파일 `CWE401_Memory_Leak__wchar_t_realloc_01.c` 62행 (구역: good)
- 도구 메시지: 'data' may be set to null if 'realloc' fails, which may result in a leak of the original buffer
- 지적에 붙은 CWE: 401

```c
   57 static void goodB2G()
   58 {
   59     wchar_t * data;
   60     data = NULL;
   61     /* POTENTIAL FLAW: Allocate memory on the heap */
>  62     data = (wchar_t *)realloc(data, 100*sizeof(wchar_t));
   63     if (data == NULL) {exit(-1);}
   64     /* Initialize and make use of data */
   65     wcscpy(data, L"A String");
   66     printWLine(data);
   67     /* FIX: Deallocate memory */
```

## 3. clang-tidy `clang-analyzer-security.insecureAPI.strcpy` — 케이스 CWE-121 (하위)

- 파일 `CWE121_Stack_Based_Buffer_Overflow__dest_char_alloca_cpy_01.c` 60행 (구역: good)
- 도구 메시지: Call to function 'strcpy' is insecure as it does not provide bounding of the memory buffer. Replace unbounded copy functions with analogous functions that support length arguments such as 'strlcpy'. CWE-119
- 지적에 붙은 CWE: 120, 676

```c
   47 static void goodG2B()
   48 {
   49     char * data;
   50     char * dataBadBuffer = (char *)ALLOCA(50*sizeof(char));
   51     char * dataGoodBuffer = (char *)ALLOCA(100*sizeof(char));
   52     /* FIX: Set a pointer to a "large" buffer, thus avoiding buffer overflows in the sinks. */
   53     data = dataGoodBuffer;
   54     data[0] = '\0'; /* null terminate */
   55     {
   56         char source[100];
   57         memset(source, 'C', 100-1); /* fill with 'C's */
   58         source[100-1] = '\0'; /* null terminate */
   59         /* POTENTIAL FLAW: Possible buffer overflow if the size of data is less than the length of source */
>  60         strcpy(data, source);
   61         printLine(data);
   62     }
   63 }
   64 
   65 void CWE121_Stack_Based_Buffer_Overflow__dest_char_alloca_cpy_01_good()
```

## 4. clang-tidy `clang-analyzer-security.insecureAPI.strcpy` — 케이스 CWE-122 (하위)

- 파일 `CWE122_Heap_Based_Buffer_Overflow__c_CWE193_char_cpy_01.c` 59행 (구역: good)
- 도구 메시지: Call to function 'strcpy' is insecure as it does not provide bounding of the memory buffer. Replace unbounded copy functions with analogous functions that support length arguments such as 'strlcpy'. CWE-119
- 지적에 붙은 CWE: 120, 676

```c
   49 static void goodG2B()
   50 {
   51     char * data;
   52     data = NULL;
   53     /* FIX: Allocate space for a null terminator */
   54     data = (char *)malloc((10+1)*sizeof(char));
   55     if (data == NULL) {exit(-1);}
   56     {
   57         char source[10+1] = SRC_STRING;
   58         /* POTENTIAL FLAW: data may not have enough space to hold source */
>  59         strcpy(data, source);
   60         printLine(data);
   61         free(data);
   62     }
   63 }
   64 
```

## 5. clang-tidy `cert-err33-c` — 케이스 CWE-690 (하위)

- 파일 `CWE690_NULL_Deref_From_Return__fopen_01.c` 47행 (구역: good)
- 도구 메시지: the value returned by this function should not be disregarded; neglecting it may lead to errors
- 지적에 붙은 CWE: 252

```c
   37 static void goodB2G()
   38 {
   39     FILE * data;
   40     /* Initialize data */
   41     data = NULL;
   42     /* POTENTIAL FLAW: Open a file without checking the return value for NULL */
   43     data = fopen("file.txt", "w+");
   44     /* FIX: check the return value */
   45     if (data != NULL)
   46     {
>  47         fclose(data);
   48     }
   49 }
   50 
   51 void CWE690_NULL_Deref_From_Return__fopen_01_good()
   52 {
```

## 6. clang-tidy `clang-analyzer-security.insecureAPI.strcpy` — 케이스 CWE-127 (하위)

- 파일 `CWE127_Buffer_Underread__char_declare_cpy_01.c` 59행 (구역: good)
- 도구 메시지: Call to function 'strcpy' is insecure as it does not provide bounding of the memory buffer. Replace unbounded copy functions with analogous functions that support length arguments such as 'strlcpy'. CWE-119
- 지적에 붙은 CWE: 120, 676

```c
   46 static void goodG2B()
   47 {
   48     char * data;
   49     char dataBuffer[100];
   50     memset(dataBuffer, 'A', 100-1);
   51     dataBuffer[100-1] = '\0';
   52     /* FIX: Set data pointer to the allocated memory buffer */
   53     data = dataBuffer;
   54     {
   55         char dest[100*2];
   56         memset(dest, 'C', 100*2-1); /* fill with 'C's */
   57         dest[100*2-1] = '\0'; /* null terminate */
   58         /* POTENTIAL FLAW: Possibly copy from a memory location located before the source buffer */
>  59         strcpy(dest, data);
   60         printLine(dest);
   61     }
   62 }
   63 
   64 void CWE127_Buffer_Underread__char_declare_cpy_01_good()
```

## 7. clang-tidy `clang-analyzer-cplusplus.PlacementNew` — 케이스 CWE-121 (하위)

- 파일 `CWE121_Stack_Based_Buffer_Overflow__placement_new_declare_01.cpp` 65행 (구역: good)
- 도구 메시지: Storage type is aligned to 1 bytes but allocated type is aligned to 4 bytes
- 지적에 붙은 CWE: 119

```c
   52 static void goodG2B()
   53 {
   54     char * data;
   55     char dataBadBuffer[sizeof(OneIntClass)];
   56     char dataGoodBuffer[sizeof(TwoIntsClass)];
   57     /* FIX: Initialize to a buffer at least the sizeof(TwoIntsClass) */
   58     data = dataGoodBuffer;
   59     {
   60         /* The Visual C++ compiler generates a warning if you initialize the class with ().
   61          * This will cause the compile to default-initialize the object.
   62          * See http://msdn.microsoft.com/en-us/library/wewb47ee%28v=VS.100%29.aspx
   63          */
   64         /* POTENTIAL FLAW: data may not be large enough to hold a TwoIntsClass */
>  65         TwoIntsClass * classTwo = new(data) TwoIntsClass;
   66         /* Initialize and make use of the class */
   67         classTwo->intOne = 5;
   68         classTwo->intTwo = 10; /* POTENTIAL FLAW: If sizeof(data) < sizeof(TwoIntsClass) then this line will be a buffer overflow */
   69         printIntLine(classTwo->intOne);
   70         /* skip printing classTwo->intTwo since that could be a buffer overread */
```

## 8. clang-tidy `cert-env33-c` — 케이스 CWE-78 (정확)

- 파일 `CWE78_OS_Command_Injection__wchar_t_listen_socket_popen_01.c` 169행 (구역: good)
- 도구 메시지: calling 'popen' uses a command processor
- 지적에 붙은 CWE: 78

```c
  159 static void goodG2B()
  160 {
  161     wchar_t * data;
  162     wchar_t data_buf[100] = FULL_COMMAND;
  163     data = data_buf;
  164     /* FIX: Append a fixed string to data (not user / external input) */
  165     wcscat(data, L"*.*");
  166     {
  167         FILE *pipe;
  168         /* POTENTIAL FLAW: Execute command in data possibly leading to command injection */
> 169         pipe = POPEN(data, L"w");
  170         if (pipe != NULL)
  171         {
  172             PCLOSE(pipe);
  173         }
  174     }
```

## 9. flawfinder `strcat` — 케이스 CWE-121 (하위)

- 파일 `CWE121_Stack_Based_Buffer_Overflow__src_char_declare_cat_01.c` 55행 (구역: good)
- 도구 메시지: Does not check for buffer overflows when concatenating to destination [MS-banned] (CWE-120).
- 지적에 붙은 CWE: 120

```c
   44 static void goodG2B()
   45 {
   46     char * data;
   47     char dataBuffer[100];
   48     data = dataBuffer;
   49     /* FIX: Initialize data as a small buffer that as small or smaller than the small buffer used in the sink */
   50     memset(data, 'A', 50-1); /* fill with 'A's */
   51     data[50-1] = '\0'; /* null terminate */
   52     {
   53         char dest[50] = "";
   54         /* POTENTIAL FLAW: Possible buffer overflow if data is larger than sizeof(dest)-strlen(dest)*/
>  55         strcat(dest, data);
   56         printLine(data);
   57     }
   58 }
   59 
   60 void CWE121_Stack_Based_Buffer_Overflow__src_char_declare_cat_01_good()
```

## 10. flawfinder `strncat` — 케이스 CWE-122 (하위)

- 파일 `CWE122_Heap_Based_Buffer_Overflow__c_CWE805_char_ncat_01.c` 60행 (구역: good)
- 도구 메시지: Easily used incorrectly (e.g., incorrectly computing the correct maximum size to add) [MS-banned] (CWE-120).
- 지적에 붙은 CWE: 120

```c
   47 static void goodG2B()
   48 {
   49     char * data;
   50     data = NULL;
   51     /* FIX: Allocate and point data to a large buffer that is at least as large as the large buffer used in the sink */
   52     data = (char *)malloc(100*sizeof(char));
   53     if (data == NULL) {exit(-1);}
   54     data[0] = '\0'; /* null terminate */
   55     {
   56         char source[100];
   57         memset(source, 'C', 100-1); /* fill with 'C's */
   58         source[100-1] = '\0'; /* null terminate */
   59         /* POTENTIAL FLAW: Possible buffer overflow if source is larger than sizeof(data)-strlen(data) */
>  60         strncat(data, source, 100);
   61         printLine(data);
   62         free(data);
   63     }
   64 }
   65 
```

## 11. flawfinder `strlen` — 케이스 CWE-121 (하위)

- 파일 `CWE121_Stack_Based_Buffer_Overflow__CWE806_char_declare_loop_01.c` 61행 (구역: good)
- 도구 메시지: Does not handle strings that are not \0-terminated; if given one it may perform an over-read (it could cause a crash if unprotected) (CWE-126).
- 지적에 붙은 CWE: 126

```c
   50 static void goodG2B()
   51 {
   52     char * data;
   53     char dataBuffer[100];
   54     data = dataBuffer;
   55     /* FIX: Initialize data as a small buffer that as small or smaller than the small buffer used in the sink */
   56     memset(data, 'A', 50-1); /* fill with 'A's */
   57     data[50-1] = '\0'; /* null terminate */
   58     {
   59         char dest[50] = "";
   60         size_t i, dataLen;
>  61         dataLen = strlen(data);
   62         /* POTENTIAL FLAW: Possible buffer overflow if data is larger than dest */
   63         for (i = 0; i < dataLen; i++)
   64         {
   65             dest[i] = data[i];
   66         }
```

## 12. flawfinder `wcscat` — 케이스 CWE-121 (하위)

- 파일 `CWE121_Stack_Based_Buffer_Overflow__src_wchar_t_declare_cat_01.c` 55행 (구역: good)
- 도구 메시지: Does not check for buffer overflows when concatenating to destination [MS-banned] (CWE-120).
- 지적에 붙은 CWE: 120

```c
   44 static void goodG2B()
   45 {
   46     wchar_t * data;
   47     wchar_t dataBuffer[100];
   48     data = dataBuffer;
   49     /* FIX: Initialize data as a small buffer that as small or smaller than the small buffer used in the sink */
   50     wmemset(data, L'A', 50-1); /* fill with L'A's */
   51     data[50-1] = L'\0'; /* null terminate */
   52     {
   53         wchar_t dest[50] = L"";
   54         /* POTENTIAL FLAW: Possible buffer overflow if data is larger than sizeof(dest)-wcslen(dest)*/
>  55         wcscat(dest, data);
   56         printWLine(data);
   57     }
   58 }
   59 
   60 void CWE121_Stack_Based_Buffer_Overflow__src_wchar_t_declare_cat_01_good()
```

## 13. flawfinder `strcat` — 케이스 CWE-122 (하위)

- 파일 `CWE122_Heap_Based_Buffer_Overflow__cpp_dest_char_cat_01.cpp` 61행 (구역: good)
- 도구 메시지: Does not check for buffer overflows when concatenating to destination [MS-banned] (CWE-120).
- 지적에 붙은 CWE: 120

```c
   49 static void goodG2B()
   50 {
   51     char * data;
   52     data = NULL;
   53     /* FIX: Allocate using new[] and point data to a large buffer that is at least as large as the large buffer used in the sink */
   54     data = new char[100];
   55     data[0] = '\0'; /* null terminate */
   56     {
   57         char source[100];
   58         memset(source, 'C', 100-1); /* fill with 'C's */
   59         source[100-1] = '\0'; /* null terminate */
   60         /* POTENTIAL FLAW: Possible buffer overflow if source is larger than sizeof(data)-strlen(data) */
>  61         strcat(data, source);
   62         printLine(data);
   63         delete [] data;
   64     }
   65 }
   66 
```

## 14. flawfinder `wcsncpy` — 케이스 CWE-124 (하위)

- 파일 `CWE124_Buffer_Underwrite__wchar_t_declare_ncpy_01.c` 61행 (구역: good)
- 도구 메시지: Easily used incorrectly; doesn't always \0-terminate or check for invalid pointers [MS-banned] (CWE-120).
- 지적에 붙은 CWE: 120

```c
   48 static void goodG2B()
   49 {
   50     wchar_t * data;
   51     wchar_t dataBuffer[100];
   52     wmemset(dataBuffer, L'A', 100-1);
   53     dataBuffer[100-1] = L'\0';
   54     /* FIX: Set data pointer to the allocated memory buffer */
   55     data = dataBuffer;
   56     {
   57         wchar_t source[100];
   58         wmemset(source, L'C', 100-1); /* fill with 'C's */
   59         source[100-1] = L'\0'; /* null terminate */
   60         /* POTENTIAL FLAW: Possibly copying data to memory before the destination buffer */
>  61         wcsncpy(data, source, 100-1);
   62         /* Ensure the destination buffer is null terminated */
   63         data[100-1] = L'\0';
   64         printWLine(data);
   65     }
   66 }
```

## 15. flawfinder `wprintf` — 케이스 CWE-134 (정확)

- 파일 `CWE134_Uncontrolled_Format_String__wchar_t_listen_socket_printf_01.c` 237행 (구역: good)
- 도구 메시지: If format strings can be influenced by an attacker, they can be exploited (CWE-134).
- 지적에 붙은 CWE: 134

```c
  217                 *replace = L'\0';
  218             }
  219         }
  220         while (0);
  221         if (listenSocket != INVALID_SOCKET)
  222         {
  223             CLOSE_SOCKET(listenSocket);
  224         }
  225         if (acceptSocket != INVALID_SOCKET)
  226         {
  227             CLOSE_SOCKET(acceptSocket);
  228         }
  229 #ifdef _WIN32
  230         if (wsaDataInit)
  231         {
  232             WSACleanup();
  233         }
  234 #endif
  235     }
  236     /* FIX: Specify the format disallowing a format string vulnerability */
> 237     wprintf(L"%s\n", data);
  238 }
  239 
  240 void CWE134_Uncontrolled_Format_String__wchar_t_listen_socket_printf_01_good()
  241 {
  242     goodG2B();
```

## 16. flawfinder `strncpy` — 케이스 CWE-124 (하위)

- 파일 `CWE124_Buffer_Underwrite__char_alloca_ncpy_01.c` 61행 (구역: good)
- 도구 메시지: Easily used incorrectly; doesn't always \0-terminate or check for invalid pointers [MS-banned] (CWE-120).
- 지적에 붙은 CWE: 120

```c
   48 static void goodG2B()
   49 {
   50     char * data;
   51     char * dataBuffer = (char *)ALLOCA(100*sizeof(char));
   52     memset(dataBuffer, 'A', 100-1);
   53     dataBuffer[100-1] = '\0';
   54     /* FIX: Set data pointer to the allocated memory buffer */
   55     data = dataBuffer;
   56     {
   57         char source[100];
   58         memset(source, 'C', 100-1); /* fill with 'C's */
   59         source[100-1] = '\0'; /* null terminate */
   60         /* POTENTIAL FLAW: Possibly copying data to memory before the destination buffer */
>  61         strncpy(data, source, 100-1);
   62         /* Ensure the destination buffer is null terminated */
   63         data[100-1] = '\0';
   64         printLine(data);
   65     }
   66 }
```
