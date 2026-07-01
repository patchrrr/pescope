# pescope

Minimal PE header inspector. Dumps DOS/NT headers, section table, and import names from a Windows executable without a debugger.

```
pescope.exe target.exe
```

Outputs arch, entrypoint, image base, section layout (VA/RVA/raw offsets), and imported module functions. Built directly on top of `IMAGE_NT_HEADERS` / `IMAGE_SECTION_HEADER`, no external deps. 

### Build

```
cl main.cpp /EHsc
```
