# Ansible Console - CVE 점검용 설치 제품/버전 확인 스크립트 (Windows, 읽기 전용)
#
# 사용: cve_detect.ps1 [windows java php nodejs python nginx httpd tomcat mysql mariadb postgresql]
#       인자가 없으면 전부 확인합니다. 리눅스 전용(linux)은 무시합니다.
#
# 서비스 영향과 부하를 줄이기 위한 원칙
#  - 서비스를 시작/중지/재시작하거나 설정, 레지스트리를 바꾸지 않습니다. 읽기만 합니다.
#  - 가장 낮은 CPU 우선순위(Idle)로 실행하고, 프로그램 실행(-v 등)은 10초 제한을 둡니다.
#  - 디스크 전체 검색을 하지 않고, 설치 목록(레지스트리), PATH, 정해진 폴더, 실행 중인 프로세스 경로만 봅니다.
#  - 버전은 되도록 파일의 버전 정보와 설치 목록으로 읽고, 그것으로 알 수 없을 때만 프로그램을 실행합니다.
#  - Windows PowerShell 3.0 이상(Windows Server 2012 이상)에서 동작합니다.
#
# 출력 형식(한 줄에 하나): P|제품|버전|출처|실행중|경로|상세   (리눅스용 cve_detect.sh와 같음)
#   실행중: 0 실행 안 함, 1 실행 중, 2 실행 중이지만 설치 파일이 그 뒤에 바뀜(재시작 필요)
#   windows 제품: 버전은 빌드 번호(예: 10.0.17763.6054), 경로 칸은 NVD CPE 제품 이름(예: windows_server_2019)

$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
try { (Get-Process -Id $PID).PriorityClass = 'Idle' } catch {}
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch {}   # 한글 경로가 깨지지 않게

$all = @('windows', 'java', 'php', 'nodejs', 'python', 'nginx', 'httpd', 'tomcat', 'mysql', 'mariadb', 'postgresql')
$want = @($args | ForEach-Object { "$_".ToLower() } | Where-Object { $_ })
if ($want.Count -eq 0) { $want = $all }
function Want($g) { return ($want -contains $g) }

function Clean($s) { if ($null -eq $s) { return '' }; return ("$s" -replace '[|\r\n]', ' ').Trim() }
function Emit($p, $v, $src, $st, $path, $detail) {
  Write-Output ('P|{0}|{1}|{2}|{3}|{4}|{5}' -f $p, (Clean $v), (Clean $src), $st, (Clean $path), (Clean $detail))
}
function Ver($s) { if ("$s" -match '\d+(\.\d+)+') { return $Matches[0] }; return '' }

$script:seen = @{}
function Seen($k) {
  $k = "$k".ToLower().TrimEnd('\')
  if ($script:seen.ContainsKey($k)) { return $true }
  $script:seen[$k] = 1; return $false
}

# 설치 목록 (프로그램 추가/제거). 64비트와 32비트 모두
$apps = @()
foreach ($k in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
                 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')) {
  $apps += @(Get-ItemProperty -Path $k | Where-Object { $_.DisplayName })
}
function Apps($rx) { return @($apps | Where-Object { $_.DisplayName -match $rx }) }
function AppDir($a) {   # 설치 폴더. 없으면 제거 프로그램 경로의 폴더
  $d = "$($a.InstallLocation)".Trim('"', ' ')
  if (-not $d -and "$($a.UninstallString)" -match '^"?([A-Za-z]:\\[^"]+?\\)[^\\"]+\.exe') { $d = $Matches[1] }
  return $d.TrimEnd('\')
}

# 실행 중인 프로세스 (실행 파일 경로, 명령줄, 시작 시각)
$procs = @()
try { $procs = @(Get-CimInstance Win32_Process) } catch {}
if ($procs.Count -eq 0) { try { $procs = @(Get-WmiObject Win32_Process) } catch {} }
function ProcStart($p) {
  $d = $p.CreationDate
  if ($d -is [string]) { try { $d = [Management.ManagementDateTimeConverter]::ToDateTime($d) } catch { $d = $null } }
  return $d
}
function ProcPaths($rx) {   # 이름이 맞는 실행 중인 프로세스의 실행 파일 경로
  return @($procs | Where-Object { $_.ExecutablePath -and ((Split-Path -Leaf $_.ExecutablePath) -match $rx) } |
           ForEach-Object { $_.ExecutablePath } | Sort-Object -Unique)
}
function OnPath($names) {   # PATH에서 찾은 실행 파일 (Microsoft Store 바로가기는 제외)
  return @(foreach ($n in $names) {
    Get-Command $n -CommandType Application | ForEach-Object { $_.Path } | Where-Object { $_ -notmatch '\\WindowsApps\\' }
  })
}
function Existing($patterns) { return @(foreach ($g in $patterns) { Resolve-Path -Path $g | ForEach-Object { $_.ProviderPath } }) }

# 실행 상태: $exe 실행 파일로 돌고 있는 프로세스, 또는 명령줄에 $match가 들어 있는 프로세스
#   설치 파일이 프로세스 시작 뒤에 바뀌었으면(파일을 복사한 시각 기준) 2
function State($exe, $match, $file) {
  if (-not $file) { $file = $exe }
  $f = $null; if ($file) { $f = Get-Item -LiteralPath $file }
  $st = 0
  foreach ($p in $procs) {
    $hit = ($exe -and $p.ExecutablePath -and ($p.ExecutablePath -ieq $exe)) -or
           ($match -and $p.CommandLine -and ($p.CommandLine.IndexOf($match, [StringComparison]::OrdinalIgnoreCase) -ge 0))
    if (-not $hit) { continue }
    $st = 1
    $t = ProcStart $p
    if ($t -and $f) {
      $changed = $f.LastWriteTime; if ($f.CreationTime -gt $changed) { $changed = $f.CreationTime }
      if ($changed -gt $t) { return 2 }
    }
  }
  return $st
}

function FileVer($exe) {   # 파일 버전 정보 (프로그램을 실행하지 않음)
  $vi = (Get-Item -LiteralPath $exe).VersionInfo
  if (-not $vi) { return '' }
  $v = Ver $vi.ProductVersion
  if (-not $v) { $v = Ver $vi.FileVersion }
  return $v
}

function RunExe($exe, $argline) {   # 10초 제한, 가장 낮은 우선순위로 실행하고 출력(표준 출력+오류)을 돌려줌
  try {
    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName = $exe; $psi.Arguments = $argline; $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    $p = [Diagnostics.Process]::Start($psi)
    try { $p.PriorityClass = 'Idle' } catch {}
    $o = $p.StandardOutput.ReadToEndAsync(); $e = $p.StandardError.ReadToEndAsync()
    if (-not $p.WaitForExit(10000)) { try { $p.Kill() } catch {}; return '' }
    return ($o.Result + "`n" + $e.Result)
  } catch { return '' }
}
function FirstLine($s) { return (("$s" -split "`n") | Where-Object { $_.Trim() } | Select-Object -First 1) }

# --- Windows (OS) ---
if (Want 'windows') {
  $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
  $build = 0; [void][int]::TryParse("$($cv.CurrentBuildNumber)", [ref]$build)
  $major = $cv.CurrentMajorVersionNumber; $minor = $cv.CurrentMinorVersionNumber
  if ($null -eq $major) { $parts = "$($cv.CurrentVersion)".Split('.'); $major = $parts[0]; $minor = $parts[1] }
  $v = "$major.$minor.$build"; if ($null -ne $cv.UBR) { $v = "$v.$($cv.UBR)" }
  $rel = "$($cv.DisplayVersion)"; if (-not $rel) { $rel = "$($cv.ReleaseId)" }
  $server = ("$($cv.InstallationType)" -match 'Server') -or ("$($cv.ProductName)" -match 'Server')
  $cpe = ''
  if ($server) {
    switch ($build) {
      26100 { $cpe = 'windows_server_2025' }        25398 { $cpe = 'windows_server_2022_23h2' }
      20348 { $cpe = 'windows_server_2022' }        17763 { $cpe = 'windows_server_2019' }
      14393 { $cpe = 'windows_server_2016' }        9600 { $cpe = 'windows_server_2012:r2' }
      9200 { $cpe = 'windows_server_2012' }         7601 { $cpe = 'windows_server_2008:r2' }
      default { if ($rel) { $cpe = 'windows_server_' + $rel.ToLower() } }
    }
  } elseif ($build -ge 22000) { $cpe = 'windows_11_' + $rel.ToLower() }
  elseif ($build -eq 10240) { $cpe = 'windows_10_1507' }
  elseif ($build -gt 10240) { $cpe = 'windows_10_' + $rel.ToLower() }
  elseif ($build -eq 9600) { $cpe = 'windows_8.1' }
  elseif ($build -eq 7601) { $cpe = 'windows_7' }
  $name = "$($cv.ProductName)"
  if (-not $server -and $build -ge 22000) { $name = $name -replace 'Windows 10', 'Windows 11' }   # 11도 레지스트리에는 10으로 적혀 있음
  Emit 'windows' $v 'registry' 1 $cpe ("$name $rel".Trim())
}

# --- Java (JVM을 실행하지 않음: 설치 폴더의 release 파일, 설치 목록, 파일 버전) ---
function JavaVer($s) {   # 설치 목록의 Java 8 버전 8.0.3810.9 -> 1.8.0_381
  if ("$s" -match '^8\.0\.(\d+)\.') { return '1.8.0_' + [int][Math]::Floor([int]$Matches[1] / 10) }
  return (Ver $s)
}
if (Want 'java') {
  $homes = @()
  foreach ($a in (Apps '^(Java|JDK|Eclipse Temurin|Zulu|Amazon Corretto|Microsoft Build of OpenJDK|OpenJDK|Liberica|AdoptOpenJDK|IBM Semeru|Oracle Java)')) {
    if ($a.DisplayName -match 'Auto Updater|Update Scheduler|Deployment|Documentation|Mission Control|Java\(TM\) .*Plug') { continue }
    $homes += , @((AppDir $a), $a)
  }
  if ($env:JAVA_HOME) { $homes += , @($env:JAVA_HOME.TrimEnd('\'), $null) }
  foreach ($j in @((OnPath @('java.exe')) + (ProcPaths '^javaw?\.exe$'))) {
    $h = Split-Path (Split-Path $j)
    if ((Split-Path -Leaf $h) -ieq 'jre' -and (Test-Path (Join-Path (Split-Path $h) 'release'))) { $h = Split-Path $h }
    $homes += , @($h, $null)
  }
  foreach ($e in $homes) {
    $h = $e[0]; $a = $e[1]
    $exe = ''
    foreach ($c in @('bin\java.exe', 'jre\bin\java.exe')) { if ($h -and (Test-Path -LiteralPath (Join-Path $h $c))) { $exe = Join-Path $h $c; break } }
    if (-not $exe -and -not $a) { continue }
    if ($exe) { if (Seen $h) { continue } } elseif (Seen "app:$($a.DisplayName)") { continue }
    $v = ''; $impl = ''
    $rf = Join-Path $h 'release'
    if ($h -and (Test-Path -LiteralPath $rf)) {
      $txt = Get-Content -LiteralPath $rf
      foreach ($l in $txt) {
        if ($l -match '^JAVA_VERSION="(.*)"') { $v = $Matches[1] }
        if ($l -match '^IMPLEMENTOR="(.*)"') { $impl = $Matches[1] }
      }
    }
    if (-not $v -and $a) { $v = JavaVer $a.DisplayVersion; $impl = $a.DisplayName }
    if (-not $v -and $exe) { $v = JavaVer (FileVer $exe) }
    $src = 'file'; if ($a) { $src = "registry:$($a.DisplayName)" }
    $st = 0
    if ($exe) { $st = [Math]::Max((State $exe '' ''), (State (Join-Path (Split-Path $exe) 'javaw.exe') '' $exe)) }
    Emit 'java' $v $src $st $(if ($exe) { $exe } else { $h }) $impl
  }
}

# 실행 파일 후보에서 제품 버전을 찾아 출력. $args: 실행해서 버전을 읽을 때의 인자 (파일 버전 정보가 없을 때만)
function EmitExe($prod, $exes, $runArgs, $match) {
  foreach ($x in $exes) {
    if (-not $x -or -not (Test-Path -LiteralPath $x)) { continue }
    $x = (Resolve-Path -LiteralPath $x).ProviderPath
    if (Seen $x) { continue }
    $v = FileVer $x; $how = 'file version'
    if (-not $v -and $runArgs) { $out = FirstLine (RunExe $x $runArgs); $v = Ver $out; $how = $out }
    if (-not $v) { continue }
    Emit $prod $v 'file' (State $x $match '') $x $how
  }
}

# --- PHP ---
if (Want 'php') {
  EmitExe 'php' @((OnPath @('php.exe', 'php-cgi.exe')) + (ProcPaths '^php(-cgi)?\.exe$') +
                  (Existing @('C:\php*\php.exe', 'C:\tools\php*\php.exe', 'C:\Program Files\PHP\*\php.exe', 'C:\xampp\php\php.exe'))) '-v' ''
}

# --- Node.js ---
if (Want 'nodejs') {
  $c = @(); foreach ($a in (Apps '^Node\.js')) { $d = AppDir $a; if ($d) { $c += Join-Path $d 'node.exe' } }
  EmitExe 'nodejs' @($c + (OnPath @('node.exe')) + (ProcPaths '^node\.exe$') + (Existing @('C:\Program Files\nodejs\node.exe'))) '--version' ''
}

# --- Python (python.exe의 파일 버전은 형식이 달라 -V로 확인) ---
if (Want 'python') {
  $c = @()
  foreach ($root in @('HKLM:\SOFTWARE\Python\PythonCore\*\InstallPath', 'HKLM:\SOFTWARE\WOW6432Node\Python\PythonCore\*\InstallPath')) {
    foreach ($ip in @(Get-ItemProperty -Path $root)) {
      $e = "$($ip.ExecutablePath)"; if (-not $e -and $ip.'(default)') { $e = Join-Path $ip.'(default)' 'python.exe' }
      if ($e) { $c += $e }
    }
  }
  $c += (OnPath @('python.exe', 'python3.exe')) + (ProcPaths '^python[0-9.]*\.exe$')
  foreach ($x in $c) {
    if (-not $x -or -not (Test-Path -LiteralPath $x)) { continue }
    $x = (Resolve-Path -LiteralPath $x).ProviderPath
    if (Seen $x) { continue }
    $out = FirstLine (RunExe $x '-V'); $v = Ver $out
    if ($v -and -not (Seen "python:$(Split-Path $x):$v")) { Emit 'python' $v 'file' 0 $x $out }   # 같은 폴더의 python.exe와 python3.exe는 한 번만
  }
}

# --- Nginx (nginx.exe에는 파일 버전 정보가 없어 -v로 확인. 설정 파일은 읽지 않음) ---
if (Want 'nginx') {
  EmitExe 'nginx' @((OnPath @('nginx.exe')) + (ProcPaths '^nginx\.exe$') + (Existing @('C:\nginx*\nginx.exe', 'C:\tools\nginx*\nginx.exe'))) '-v' ''
}

# --- Apache HTTP Server ---
if (Want 'httpd') {
  $c = @(); foreach ($a in (Apps '^Apache HTTP Server')) { $d = AppDir $a; if ($d) { $c += Join-Path $d 'bin\httpd.exe' } }
  EmitExe 'httpd' @($c + (ProcPaths '^httpd\.exe$') + (OnPath @('httpd.exe')) +
                    (Existing @('C:\Apache24\bin\httpd.exe', 'C:\Program Files\Apache*\bin\httpd.exe', 'C:\xampp\apache\bin\httpd.exe'))) '-v' ''
}

# --- Tomcat (실제 실행되는 catalina.jar 안의 ServerInfo.properties로 확인) ---
function TomcatJarVer($jar) {
  try {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $z = [IO.Compression.ZipFile]::OpenRead($jar)
    try {
      $en = $z.GetEntry('org/apache/catalina/util/ServerInfo.properties')
      if (-not $en) { return '' }
      $r = New-Object IO.StreamReader($en.Open())
      try { $txt = $r.ReadToEnd() } finally { $r.Close() }
      if ($txt -match '(?m)^server\.number=(\S+)') { return $Matches[1] }
      if ($txt -match '(?m)^server\.info=.*/(\S+)') { return $Matches[1] }
    } finally { $z.Dispose() }
  } catch {}
  return ''
}
if (Want 'tomcat') {
  $hs = @()
  $regs = @{}
  foreach ($a in (Apps '^Apache Tomcat')) { $d = AppDir $a; if ($d) { $hs += $d; $regs[$d.ToLower()] = $a } }
  foreach ($p in $procs) {
    if ($p.CommandLine -match 'catalina\.home="?([^" ]+)') { $hs += $Matches[1].TrimEnd('\') }
    if ($p.ExecutablePath -and ((Split-Path -Leaf $p.ExecutablePath) -match '^tomcat\d*\.exe$')) { $hs += Split-Path (Split-Path $p.ExecutablePath) }
  }
  $hs += Existing @('C:\tomcat*', 'C:\apache-tomcat*', 'C:\Program Files\Apache Software Foundation\Tomcat*', 'C:\Program Files\Tomcat*')
  foreach ($h in $hs) {
    if (-not $h -or -not (Test-Path -LiteralPath (Join-Path $h 'lib'))) { continue }
    $h = (Resolve-Path -LiteralPath $h).ProviderPath.TrimEnd('\')
    if (Seen $h) { continue }
    $jar = Join-Path $h 'lib\catalina.jar'
    $v = ''; $how = ''
    if (Test-Path -LiteralPath $jar) { $v = TomcatJarVer $jar; if ($v) { $how = 'catalina.jar' } }
    if (-not $v -and (Test-Path -LiteralPath (Join-Path $h 'RELEASE-NOTES'))) {
      $l = Select-String -LiteralPath (Join-Path $h 'RELEASE-NOTES') -Pattern 'Apache Tomcat Version ([0-9.]+)' | Select-Object -First 1
      if ($l) { $v = $l.Matches[0].Groups[1].Value; $how = 'RELEASE-NOTES' }
    }
    $a = $regs[$h.ToLower()]
    if (-not $v -and $a) { $v = Ver $a.DisplayVersion; $how = 'registry' }
    $src = 'file'; if ($a) { $src = "registry:$($a.DisplayName)" }
    Emit 'tomcat' $v $src (State '' "catalina.home=$h" $jar) $h $how
  }
}

# --- MySQL / MariaDB (서버 실행 파일의 버전 정보, 없으면 --version) ---
if ((Want 'mysql') -or (Want 'mariadb')) {
  $c = @()
  foreach ($a in (Apps '^(MySQL Server|MariaDB)')) { $d = AppDir $a; if ($d) { $c += Join-Path $d 'bin\mysqld.exe'; $c += Join-Path $d 'bin\mariadbd.exe' } }
  $c += (ProcPaths '^(mysqld|mariadbd)\.exe$') + (OnPath @('mysqld.exe', 'mariadbd.exe')) +
        (Existing @('C:\Program Files\MySQL\MySQL Server*\bin\mysqld.exe', 'C:\Program Files\MariaDB*\bin\mariadbd.exe',
                    'C:\Program Files\MariaDB*\bin\mysqld.exe', 'C:\xampp\mysql\bin\mysqld.exe'))
  foreach ($x in $c) {
    if (-not $x -or -not (Test-Path -LiteralPath $x)) { continue }
    $x = (Resolve-Path -LiteralPath $x).ProviderPath
    if (Seen $x) { continue }
    $out = FirstLine (RunExe $x '--version')
    $v = Ver ($out -replace '^.*?Ver\s+', ''); if (-not $v) { $v = FileVer $x; $out = 'file version' }
    if (-not $v) { continue }
    $p = 'mysql'; if ("$x $out" -match 'mariadb') { $p = 'mariadb' }
    Emit $p $v 'file' (State $x '' '') $x $out
  }
}

# --- PostgreSQL ---
if (Want 'postgresql') {
  $c = @(); foreach ($a in (Apps '^PostgreSQL \d')) { $d = AppDir $a; if ($d) { $c += Join-Path $d 'bin\postgres.exe' } }
  EmitExe 'postgresql' @($c + (ProcPaths '^postgres\.exe$') + (Existing @('C:\Program Files\PostgreSQL\*\bin\postgres.exe'))) '--version' ''
}

Write-Output 'D|done'
exit 0
