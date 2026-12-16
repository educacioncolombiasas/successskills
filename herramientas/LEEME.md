# Cómo se actualiza este sitio

El sitio publica la app Success Skills cifrada. Sin el usuario y la contraseña no se puede leer.

Para regenerarlo desde la app actualizada:

    SS_PASS='<contraseña>' python3 herramientas/build_site.py app.html - --out . --keys /ruta/fuera/del/repo/keys.json

- El guion `-` reutiliza los videos e imágenes ya cifrados en `m/`.
- Si la app trae archivos nuevos, pásale una carpeta con un archivo por id.
- No guardes la contraseña ni keys.json en este repositorio.
