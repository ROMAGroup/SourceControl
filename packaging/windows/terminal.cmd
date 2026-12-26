@rem The Start menu's "SourceControl terminal": here `sc` is SourceControl and
@rem not Windows' own program of that name.
@set "PATH=%~dp0;%PATH%"
@cd /d "%USERPROFILE%"
@sc --version
