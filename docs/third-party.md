# Компоненты сборки Pi 1.1.0 для Windows

* CPython 3.12.10 — [PSF License и сторонние компоненты](https://docs.python.org/3.12/license.html).
* Qt, PySide6 Essentials и Shiboken6 6.12.0 — [GNU LGPL 3.0](https://www.gnu.org/licenses/lgpl-3.0.html)
  и [GNU GPL 3.0](https://www.gnu.org/licenses/gpl-3.0.html).
  Исходники: [Qt](https://download.qt.io/archive/qt/6.12/6.12.0/)
  и [Qt for Python](https://code.qt.io/cgit/pyside/pyside-setup.git/).
  Для замены библиотек можно использовать исходники Pi: установите совместимые
  пакеты в отдельное окружение, выполните `python -m ae_plugin_installer`
  или пересоберите приложение по инструкции в README.
* 7-Zip 25.01, Igor Pavlov — GNU LGPL с ограничением unRAR и компонентами
  под BSD. Текст включён в EXE как `7zip\License.txt`.
  [Исходники и лицензия](https://www.7-zip.org/download.html).
* PyInstaller 6.22.3 — [лицензия и исключение для загрузчика](https://pyinstaller.org/en/stable/license.html).
