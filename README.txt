ASPR Dashboard v1.0
===================
by Ramiro (ramigardner) · MIT · moteroenchilado@gmail.com

USO RÁPIDO
──────────
1. Copiá esta carpeta en el pendrive o en cualquier directorio
2. Asegurate de tener el nodo ASPR corriendo (aspr_oracle_node_v2_1.py)
3. Doble click en INICIAR.bat  (Windows)
   o corré:  python aspr_server.py
4. Se abre el browser automáticamente en http://localhost:7770

ARCHIVOS
────────
  index.html       → dashboard visual (no modificar)
  aspr_server.py   → servidor local proxy
  aspr_sim.py      → simulador de escenarios (opcional, corre aparte)
  README.txt       → este archivo

OPCIONES
────────
  # Nodo en otro equipo de la red:
  python aspr_server.py --node 192.168.1.5:7771

  # Cambiar puerto del dashboard:
  python aspr_server.py --port 8080

  # Sin abrir browser automáticamente:
  python aspr_server.py --no-browser

  # Simulador standalone:
  python aspr_sim.py              → menú interactivo
  python aspr_sim.py --auto       → corre todos los escenarios
  python aspr_sim.py --scenario 2 → escenario específico
  python aspr_sim.py --clear      → limpia vault de simulación

REQUISITOS
──────────
  Python 3.8+  (sin dependencias extra para el server)
  El nodo ASPR requiere: cryptography, requests

DASHBOARD — SECCIONES
─────────────────────
  Overview     → karma en tiempo real, tabla de dispositivos, integridad
  Dispositivos → componentes M/C/A/E/R, historial de karma, datos raw
  Chain        → últimos bloques del vault, detalle por bloque
  Energía      → índice de consumo relativo, ranking de eficiencia
  Simulador    → 6 escenarios, comparación de fórmulas v1.1/v1.2/custom

FÓRMULA DE KARMA
────────────────
  K = M·0.30 + C·0.25 + A·0.20 + E·0.15 + R·0.10

  M — Memoria actualizada (evolución entre ciclos)
  C — Ciclos completados  (predicción → verificación → corrección)
  A — Anclaje externo     (proporción de fuentes verificables)
  E — Eficiencia          (valor por unidad de latencia y energía)
  R — Corrección demostrada (cambio sostenido después del error)

github.com/ramigardner/aspr-gardener
