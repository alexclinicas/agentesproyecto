<?php
require_once 'config.php';

$action = $_GET['action'] ?? '';
$input = getInput();

switch ($action) {

// ═══════════════════════════════════
// USUARIOS / AUTH
// ═══════════════════════════════════
case 'get_user':
    $db = getDB();
    $uid = $input['uid'] ?? '';
    if (!$uid) respond(['error' => 'uid required'], 400);
    $stmt = $db->prepare("SELECT * FROM usuarios WHERE id = ?");
    $stmt->execute([$uid]);
    $user = $stmt->fetch();
    if (!$user) {
        $db->prepare("INSERT INTO usuarios (id) VALUES (?)")->execute([$uid]);
        $user = ['id' => $uid, 'nombre' => 'Estudiante', 'streak_days' => 0];
    }
    respond($user);

case 'login':
    $db = getDB();
    $email = trim($input['email'] ?? '');
    $password = $input['password'] ?? '';
    if (!$email || !$password) respond(['error' => 'Campos requeridos'], 400);
    // Rate limiting: max 10 intentos por IP cada 15 minutos (archivo temporal)
    $ip = $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
    $rateFile = sys_get_temp_dir() . '/rl_' . md5($ip) . '.json';
    $rateData = file_exists($rateFile) ? json_decode(file_get_contents($rateFile), true) : ['count'=>0,'reset'=>time()+900];
    if (time() > $rateData['reset']) $rateData = ['count'=>0,'reset'=>time()+900];
    if ($rateData['count'] >= 10) respond(['error' => 'Demasiados intentos. Espera 15 minutos.'], 429);
    $rateData['count']++;
    file_put_contents($rateFile, json_encode($rateData), LOCK_EX);
    $stmt = $db->prepare("SELECT * FROM usuarios WHERE email = ? AND activo = 1");
    $stmt->execute([$email]);
    $user = $stmt->fetch();
    if (!$user || !password_verify($password, $user['password_hash'])) {
        respond(['error' => 'Credenciales incorrectas'], 401);
    }
    $today = date('Y-m-d');
    $lastDate = $user['last_study_date'];
    $streak = $user['streak_days'];
    if ($lastDate) {
        $diff = (strtotime($today) - strtotime($lastDate)) / 86400;
        if ($diff == 1) $streak++;
        elseif ($diff > 1) $streak = 1;
    } else { $streak = 1; }
    $db->prepare("UPDATE usuarios SET last_active=NOW(), streak_days=?, last_study_date=? WHERE id=?")
       ->execute([$streak, $today, $user['id']]);
    $user['streak_days'] = $streak;
    unset($user['password_hash']);
    respond($user);

case 'register':
    $db = getDB();
    $admin_token = $input['admin_token'] ?? '';
    $stmt = $db->prepare("SELECT id FROM usuarios WHERE id = ? AND rol = 'admin'");
    $stmt->execute([$admin_token]);
    if (!$stmt->fetch()) respond(['error' => 'No autorizado'], 403);
    $nombre = trim($input['nombre'] ?? '');
    $email = trim($input['email'] ?? '');
    $password = $input['password'] ?? '';
    if (!$nombre || !$email || !$password) respond(['error' => 'Campos requeridos'], 400);
    $check = $db->prepare("SELECT id FROM usuarios WHERE email = ?");
    $check->execute([$email]);
    if ($check->fetch()) respond(['error' => 'Email ya registrado'], 409);
    $hash = password_hash($password, PASSWORD_DEFAULT);
    $uid = 'u_' . time() . '_' . substr(md5($email), 0, 6);
    $db->prepare("INSERT INTO usuarios (id, nombre, email, password_hash, rol) VALUES (?,?,?,?,'alumno')")
       ->execute([$uid, $nombre, $email, $hash]);
    respond(['ok' => true, 'uid' => $uid]);

case 'change_password':
    $db = getDB();
    $uid = $input['uid'] ?? '';
    $old = $input['old_password'] ?? '';
    $new = $input['new_password'] ?? '';
    $stmt = $db->prepare("SELECT password_hash FROM usuarios WHERE id=?");
    $stmt->execute([$uid]);
    $row = $stmt->fetch();
    if (!$row || !password_verify($old, $row['password_hash'])) respond(['error' => 'Contraseña actual incorrecta'], 401);
    $db->prepare("UPDATE usuarios SET password_hash=? WHERE id=?")->execute([password_hash($new, PASSWORD_DEFAULT), $uid]);
    respond(['ok' => true]);

case 'setup_admin':
    $db = getDB();
    $count = $db->query("SELECT COUNT(*) FROM usuarios WHERE rol='admin'")->fetchColumn();
    if ($count > 0) respond(['error' => 'Admin ya existe'], 409);
    $password = $input['password'] ?? 'Admin123!';
    $email = $input['email'] ?? 'admin@cuydoctor.com';
    $hash = password_hash($password, PASSWORD_DEFAULT);
    $uid = 'admin_' . time();
    $db->prepare("INSERT INTO usuarios (id, nombre, email, password_hash, rol) VALUES (?,'Administrador',?,?,'admin')")
       ->execute([$uid, $email, $hash]);
    respond(['ok' => true, 'uid' => $uid]);

// ═══════════════════════════════════
// ADMIN USUARIOS
// ═══════════════════════════════════
case 'admin_get_users':
    $db = getDB();
    $admin_uid = $input['uid'] ?? '';
    $stmt = $db->prepare("SELECT rol FROM usuarios WHERE id=?");
    $stmt->execute([$admin_uid]);
    $row = $stmt->fetch();
    if (!$row || $row['rol'] !== 'admin') respond(['error' => 'No autorizado'], 403);
    $users = $db->query("SELECT id,nombre,email,rol,streak_days,last_active,last_study_date,activo,created_at FROM usuarios WHERE rol='alumno' ORDER BY created_at DESC")->fetchAll();
    respond($users);

case 'admin_toggle_user':
    $db = getDB();
    $admin_uid = $input['uid'] ?? '';
    $target = $input['target_uid'] ?? '';
    $stmt = $db->prepare("SELECT rol FROM usuarios WHERE id=?");
    $stmt->execute([$admin_uid]);
    $row = $stmt->fetch();
    if (!$row || $row['rol'] !== 'admin') respond(['error' => 'No autorizado'], 403);
    $db->prepare("UPDATE usuarios SET activo = 1 - activo WHERE id=?")->execute([$target]);
    respond(['ok' => true]);

case 'admin_delete_user':
    $db = getDB();
    $admin_uid = $input['uid'] ?? '';
    $target = $input['target_uid'] ?? '';
    $stmt = $db->prepare("SELECT rol FROM usuarios WHERE id=?");
    $stmt->execute([$admin_uid]);
    $row = $stmt->fetch();
    if (!$row || $row['rol'] !== 'admin') respond(['error' => 'No autorizado'], 403);
    $db->prepare("DELETE FROM respuestas WHERE usuario_id=?")->execute([$target]);
    $db->prepare("DELETE FROM flashcard_progreso WHERE usuario_id=?")->execute([$target]);
    $db->prepare("DELETE FROM flashcard_historial WHERE usuario_id=?")->execute([$target]);
    $db->prepare("DELETE FROM sesiones WHERE usuario_id=?")->execute([$target]);
    $db->prepare("DELETE FROM usuarios WHERE id=?")->execute([$target]);
    respond(['ok' => true]);

case 'admin_get_user_stats':
    $db = getDB();
    $admin_uid = $input['uid'] ?? '';
    $target = $input['target_uid'] ?? '';
    $stmt = $db->prepare("SELECT rol FROM usuarios WHERE id=?");
    $stmt->execute([$admin_uid]);
    $row = $stmt->fetch();
    if (!$row || $row['rol'] !== 'admin') respond(['error' => 'No autorizado'], 403);
    $uinfo = $db->prepare("SELECT id,nombre,email,streak_days,last_active,created_at FROM usuarios WHERE id=?");
    $uinfo->execute([$target]);
    $userInfo = $uinfo->fetch();
    $totals = $db->prepare("SELECT COUNT(*) as total, SUM(es_correcta) as correctas FROM respuestas WHERE usuario_id=?");
    $totals->execute([$target]);
    $totalRow = $totals->fetch();
    $bySp = $db->prepare("SELECT p.especialidad, COUNT(*) as total, SUM(r.es_correcta) as correctas, SUM(1-r.es_correcta) as errores FROM respuestas r JOIN preguntas p ON p.id=r.pregunta_id WHERE r.usuario_id=? GROUP BY p.especialidad ORDER BY errores DESC");
    $bySp->execute([$target]);
    $bySpecialty = $bySp->fetchAll();
    $ses = $db->prepare("SELECT * FROM sesiones WHERE usuario_id=? ORDER BY created_at DESC LIMIT 10");
    $ses->execute([$target]);
    $sessions = $ses->fetchAll();
    $fc = $db->prepare("SELECT COALESCE(fp.status,'NO SÉ') as status, COUNT(*) as total FROM flashcards f LEFT JOIN flashcard_progreso fp ON fp.flashcard_id=f.id AND fp.usuario_id=? GROUP BY COALESCE(fp.status,'NO SÉ')");
    $fc->execute([$target]);
    $fcStats = $fc->fetchAll();
    respond(['user'=>$userInfo,'totals'=>$totalRow,'by_specialty'=>$bySpecialty,'sessions'=>$sessions,'fc_stats'=>$fcStats]);

case 'admin_ranking':
    $db = getDB();
    $admin_uid = $input['uid'] ?? '';
    $stmt = $db->prepare("SELECT rol FROM usuarios WHERE id=?");
    $stmt->execute([$admin_uid]);
    $row = $stmt->fetch();
    if (!$row || $row['rol'] !== 'admin') respond(['error' => 'No autorizado'], 403);
    $ranking = $db->query("SELECT u.nombre,u.email,u.streak_days,COUNT(r.id) as total_resp,SUM(r.es_correcta) as correctas,ROUND(SUM(r.es_correcta)/NULLIF(COUNT(r.id),0)*100,1) as efectividad FROM usuarios u LEFT JOIN respuestas r ON r.usuario_id=u.id WHERE u.rol='alumno' GROUP BY u.id ORDER BY efectividad DESC,total_resp DESC")->fetchAll();
    respond($ranking);

// ═══════════════════════════════════
// PREGUNTAS
// ═══════════════════════════════════
case 'get_preguntas':
    $db = getDB();
    $sp      = $input['especialidad'] ?? 'todas';
    $tema    = $input['tema']         ?? 'todos';
    $subtema = $input['subtema']      ?? 'todos';
    $diff    = $input['dificultad']   ?? 'todas';
    $anio    = $input['anio']         ?? 'todos';
    $examen  = $input['examen']       ?? 'todos';
    $tipo    = $input['tipo']         ?? 'todos';
    $frec    = $input['frecuencia']   ?? 'todos';
    $uid     = $input['uid']          ?? '';
    $solo_err= $input['solo_errores'] ?? false;
    $limit   = min((int)($input['limit'] ?? 200), 9999);

    $sql = "SELECT * FROM preguntas WHERE activa = 1";
    $params = [];
    if ($sp      !== 'todas') { $sql .= " AND especialidad = ?"; $params[] = $sp; }
    if ($tema    !== 'todos') { $sql .= " AND tema LIKE ?";      $params[] = '%'.$tema.'%'; }
    if ($subtema !== 'todos') { $sql .= " AND subtema LIKE ?";   $params[] = '%'.$subtema.'%'; }
    if ($diff    !== 'todas') { $sql .= " AND dificultad = ?";   $params[] = $diff; }
    if ($anio    !== 'todos') { $sql .= " AND anio = ?";         $params[] = $anio; }
    if ($examen  !== 'todos') { $sql .= " AND examen = ?";       $params[] = $examen; }
    if ($tipo    !== 'todos') { $sql .= " AND tipo = ?";         $params[] = $tipo; }
    if ($frec    !== 'todos') { $sql .= " AND frecuencia = ?";   $params[] = $frec; }
    if ($solo_err && $uid) {
        $sql .= " AND EXISTS (SELECT 1 FROM respuestas r WHERE r.pregunta_id=id AND r.usuario_id=? AND r.es_correcta=0)";
        $params[] = $uid;
    }
    $sql .= $limit <= 500 ? " ORDER BY RAND()" : " ORDER BY id DESC";
    $sql .= " LIMIT " . intval($limit);
    $stmt = $db->prepare($sql);
    $stmt->execute($params);
    respond($stmt->fetchAll());

case 'get_especialidades':
    $db = getDB();
    $stmt = $db->query("SELECT DISTINCT especialidad FROM preguntas WHERE activa=1 ORDER BY especialidad");
    respond($stmt->fetchAll(PDO::FETCH_COLUMN));

case 'get_temas':
    $db = getDB();
    $sp = $input['especialidad'] ?? 'todas';
    if ($sp === 'todas') {
        $stmt = $db->query("SELECT DISTINCT tema FROM preguntas WHERE activa=1 AND tema!='' ORDER BY tema");
    } else {
        $stmt = $db->prepare("SELECT DISTINCT tema FROM preguntas WHERE activa=1 AND especialidad=? AND tema!='' ORDER BY tema");
        $stmt->execute([$sp]);
    }
    respond($stmt->fetchAll(PDO::FETCH_COLUMN));

case 'get_subtemas':
    $db = getDB();
    $sp   = $input['especialidad'] ?? 'todas';
    $tema = $input['tema']         ?? 'todos';
    $sql  = "SELECT DISTINCT subtema FROM preguntas WHERE activa=1 AND subtema!=''";
    $params = [];
    if ($sp   !== 'todas') { $sql .= " AND especialidad=?"; $params[] = $sp; }
    if ($tema !== 'todos') { $sql .= " AND tema=?";         $params[] = $tema; }
    $sql .= " ORDER BY subtema";
    $stmt = $db->prepare($sql);
    $stmt->execute($params);
    respond($stmt->fetchAll(PDO::FETCH_COLUMN));

case 'get_anios':
    $db = getDB();
    $stmt = $db->query("SELECT DISTINCT anio FROM preguntas WHERE activa=1 AND anio!='' ORDER BY anio DESC");
    respond($stmt->fetchAll(PDO::FETCH_COLUMN));

case 'get_examenes':
    $db = getDB();
    $stmt = $db->query("SELECT DISTINCT examen FROM preguntas WHERE activa=1 AND examen!='' ORDER BY examen");
    respond($stmt->fetchAll(PDO::FETCH_COLUMN));

case 'bulk_insert_preguntas':
    $db = getDB();
    $admin_uid = $input['uid'] ?? '';
    $stmt_auth = $db->prepare("SELECT rol FROM usuarios WHERE id=?");
    $stmt_auth->execute([$admin_uid]);
    $auth_row = $stmt_auth->fetch();
    if (!$auth_row || $auth_row['rol'] !== 'admin') respond(['error' => 'No autorizado'], 403);
    $preguntas = $input['preguntas'] ?? [];
    if (!$preguntas) respond(['error' => 'No questions provided'], 400);
    $sql = "INSERT INTO preguntas 
        (tipo, frecuencia, especialidad, tema, tema2, subtema,
         pregunta, alternativa_a, alternativa_b, alternativa_c, alternativa_d, alternativa_e,
         respuesta_correcta, largo, dificultad,
         imagen_url, qx_url, vm_url, nvm_url,
         fuente, examen, anio, rango_anio)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)";
    $stmt  = $db->prepare($sql);
    $count = 0;
    $errors = [];
    foreach ($preguntas as $idx => $q) {
        try {
            $diff = strtoupper(trim($q['dificultad'] ?? 'MODERADO'));
            $diff = str_replace(
                ['Á','á','É','é','Í','í','Ó','ó','Ú','ú'],
                ['A','a','E','e','I','i','O','o','U','u'],
                $diff
            );
            $diffMap = ['FACIL'=>'FÁCIL','DIFICIL'=>'DIFÍCIL','EASY'=>'FÁCIL','HARD'=>'DIFÍCIL'];
            $diff = $diffMap[$diff] ?? (in_array($diff,['FÁCIL','MODERADO','DIFÍCIL']) ? $diff : 'MODERADO');
            $fuente = trim(($q['examen'] ?? '') . ' ' . ($q['anio'] ?? ''));
            $stmt->execute([
                $q['tipo']       ?? 'COMUN',
                $q['frecuencia'] ?? 'Tipica',
                $q['especialidad'] ?? 'General',
                $q['tema']       ?? '',
                $q['tema2']      ?? '',
                $q['subtema']    ?? '',
                $q['pregunta']   ?? '',
                $q['a'] ?? '', $q['b'] ?? '', $q['c'] ?? '', $q['d'] ?? '', $q['e'] ?? '',
                strtoupper($q['correcta'] ?? 'A'),
                $q['largo']      ?? '',
                $diff,
                $q['imagen']     ?? '',
                $q['qx']         ?? '',
                $q['vm']         ?? '',
                $q['nvm']        ?? '',
                trim($fuente),
                $q['examen']     ?? '',
                $q['anio']       ?? '',
                $q['rango']      ?? ''
            ]);
            $count++;
        } catch(Exception $e) {
            $errors[] = "Fila $idx: " . $e->getMessage();
        }
    }
    respond(['inserted' => $count, 'errors' => $errors, 'total_received' => count($preguntas)]);

case 'clear_preguntas':
    $db = getDB();
    $admin_uid = $input['uid'] ?? '';
    $stmt_auth = $db->prepare("SELECT rol FROM usuarios WHERE id=?");
    $stmt_auth->execute([$admin_uid]);
    $auth_row = $stmt_auth->fetch();
    if (!$auth_row || $auth_row['rol'] !== 'admin') respond(['error' => 'No autorizado'], 403);
    $sp = $input['especialidad'] ?? null;
    if ($sp) {
        $db->prepare("DELETE FROM preguntas WHERE especialidad=?")->execute([$sp]);
    } else {
        $db->exec("TRUNCATE TABLE preguntas");
    }
    respond(['ok' => true]);


case 'get_preguntas_by_ids':
    $db = getDB();
    $ids = $input['ids'] ?? [];
    if (!$ids) respond([]);
    $placeholders = implode(',', array_fill(0, count($ids), '?'));
    $stmt = $db->prepare("SELECT * FROM preguntas WHERE id IN ($placeholders) AND activa=1");
    $stmt->execute(array_map('intval', $ids));
    respond($stmt->fetchAll());

case 'get_pregunta_by_id':
    $db = getDB();
    $id = (int)($input['id'] ?? 0);
    if (!$id) respond(['error' => 'ID requerido'], 400);
    $stmt = $db->prepare("SELECT * FROM preguntas WHERE id=?");
    $stmt->execute([$id]);
    $row = $stmt->fetch();
    if (!$row) respond(['error' => 'No encontrada'], 404);
    respond($row);

case 'update_pregunta':
    $db = getDB();
    $uid = $input['uid'] ?? '';
    $stmt = $db->prepare("SELECT rol FROM usuarios WHERE id=?");
    $stmt->execute([$uid]);
    $row = $stmt->fetch();
    if (!$row || $row['rol'] !== 'admin') respond(['error' => 'No autorizado'], 403);
    $id = (int)($input['id'] ?? 0);
    $db->prepare("UPDATE preguntas SET tipo=?,frecuencia=?,especialidad=?,tema=?,pregunta=?,alternativa_a=?,alternativa_b=?,alternativa_c=?,alternativa_d=?,alternativa_e=?,respuesta_correcta=?,largo=?,dificultad=?,qx_url=?,vm_url=?,nvm_url=?,imagen_url=? WHERE id=?")
       ->execute([
           $input['tipo']        ?? 'COMUN',
           $input['frecuencia']  ?? 'Tipica',
           $input['especialidad']?? '',
           $input['tema']        ?? '',
           $input['pregunta']    ?? '',
           $input['a']  ?? '', $input['b']  ?? '', $input['c']  ?? '',
           $input['d']  ?? '', $input['e']  ?? '',
           $input['correcta']    ?? 'A',
           $input['largo']       ?? '',
           $input['dificultad']  ?? 'MODERADO',
           $input['qx']          ?? '',
           $input['vm']          ?? '',
           $input['nvm']         ?? '',
           $input['imagen']      ?? '',
           $id
       ]);
    respond(['ok' => true]);

case 'delete_pregunta':
    $db = getDB();
    $uid = $input['uid'] ?? '';
    $stmt = $db->prepare("SELECT rol FROM usuarios WHERE id=?");
    $stmt->execute([$uid]);
    $row = $stmt->fetch();
    if (!$row || $row['rol'] !== 'admin') respond(['error' => 'No autorizado'], 403);
    $id = (int)($input['id'] ?? 0);
    $db->prepare("DELETE FROM respuestas WHERE pregunta_id=?")->execute([$id]);
    $db->prepare("DELETE FROM preguntas WHERE id=?")->execute([$id]);
    respond(['ok' => true]);

// ═══════════════════════════════════
// RESPUESTAS Y SESIONES
// ═══════════════════════════════════
case 'save_respuesta':
    $db = getDB();
    $uid     = $input['uid']         ?? '';
    $pid     = (int)($input['pregunta_id'] ?? 0);
    $resp    = $input['respuesta']   ?? '';
    $correcta= $input['es_correcta'] ? 1 : 0;
    $sesion  = $input['sesion_id']   ?? '';
    $tiempo  = (int)($input['tiempo']?? 0);
    if (!$uid || !$pid) respond(['error' => 'Missing fields'], 400);
    $db->prepare("INSERT INTO respuestas (usuario_id,pregunta_id,respuesta_dada,es_correcta,tiempo_segundos,sesion_id) VALUES (?,?,?,?,?,?)")
       ->execute([$uid,$pid,$resp,$correcta,$tiempo,$sesion]);
    respond(['ok' => true]);

case 'save_sesion':
    $db = getDB();
    $s = $input;
    $db->prepare("INSERT INTO sesiones (id,usuario_id,especialidad,tema,total_preguntas,correctas,incorrectas,porcentaje,tiempo_total,modo) VALUES (?,?,?,?,?,?,?,?,?,?)")
       ->execute([$s['id'],$s['uid'],$s['especialidad']??'todas',$s['tema']??'todos',$s['total']??0,$s['correctas']??0,$s['incorrectas']??0,$s['porcentaje']??0,$s['tiempo']??0,$s['modo']??'normal']);
    respond(['ok' => true]);

case 'get_errores':
    $db = getDB();
    $uid = $input['uid'] ?? '';
    $sp  = $input['especialidad'] ?? 'todas';
    if (!$uid) respond([]);
    $sql = "SELECT p.id, p.especialidad, p.tema, p.tipo, p.frecuencia,
            LEFT(p.pregunta,150) as pregunta,
            p.alternativa_a as alt_a, p.alternativa_b as alt_b,
            p.alternativa_c as alt_c, p.alternativa_d as alt_d,
            p.alternativa_e as alt_e, p.largo,
            p.qx_url, p.vm_url, p.nvm_url,
            r.respuesta_dada, p.respuesta_correcta,
            CASE p.respuesta_correcta
                WHEN 'A' THEN p.alternativa_a
                WHEN 'B' THEN p.alternativa_b
                WHEN 'C' THEN p.alternativa_c
                WHEN 'D' THEN p.alternativa_d
                WHEN 'E' THEN p.alternativa_e
            END as alt_correcta,
            MAX(r.created_at) as created_at, COUNT(*) as veces
            FROM respuestas r JOIN preguntas p ON p.id=r.pregunta_id
            WHERE r.usuario_id=? AND r.es_correcta=0";
    $params = [$uid];
    if ($sp !== 'todas') { $sql .= " AND p.especialidad=?"; $params[] = $sp; }
    $sql .= " GROUP BY p.id ORDER BY MAX(r.created_at) DESC LIMIT 200";
    $stmt = $db->prepare($sql);
    $stmt->execute($params);
    respond($stmt->fetchAll());

case 'get_stats':
    $db = getDB();
    $uid = $input['uid'] ?? '';
    if (!$uid) respond([]);
    $stmt = $db->prepare("SELECT p.especialidad, COUNT(*) as total, SUM(r.es_correcta) as correctas, SUM(1-r.es_correcta) as errores FROM respuestas r JOIN preguntas p ON p.id=r.pregunta_id WHERE r.usuario_id=? GROUP BY p.especialidad ORDER BY errores DESC");
    $stmt->execute([$uid]);
    $por_sp = $stmt->fetchAll();
    $stmt2 = $db->prepare("SELECT * FROM sesiones WHERE usuario_id=? ORDER BY created_at DESC LIMIT 14");
    $stmt2->execute([$uid]);
    $sesiones = $stmt2->fetchAll();
    $stmt3 = $db->prepare("SELECT COUNT(*) as total, SUM(es_correcta) as correctas FROM respuestas WHERE usuario_id=?");
    $stmt3->execute([$uid]);
    $totales = $stmt3->fetch();
    // Also seed metas_diarias for past dates if missing
    $pastDates = $db->prepare("SELECT DATE(created_at) as fecha, COUNT(*) as total, SUM(es_correcta) as correctas FROM respuestas WHERE usuario_id=? GROUP BY DATE(created_at)");
    $pastDates->execute([$uid]);
    $uMetaStmt = $db->prepare("SELECT meta_diaria FROM usuarios WHERE id=?");
    $uMetaStmt->execute([$uid]);
    $metaVal = $uMetaStmt->fetchColumn() ?: 100;
    foreach($pastDates->fetchAll() as $pd) {
        $check = $db->prepare("SELECT 1 FROM metas_diarias WHERE usuario_id=? AND fecha=?");
        $check->execute([$uid, $pd['fecha']]);
        if (!$check->fetchColumn()) {
            $inco = $pd['total'] - $pd['correctas'];
            $alc = $pd['total'] >= $metaVal ? 1 : 0;
            $db->prepare("INSERT IGNORE INTO metas_diarias (usuario_id,fecha,meta_preguntas,realizadas,correctas,incorrectas,meta_alcanzada) VALUES (?,?,?,?,?,?,?)")
               ->execute([$uid,$pd['fecha'],$metaVal,$pd['total'],$pd['correctas'],$inco,$alc]);
        }
    }
    respond(['por_especialidad'=>$por_sp,'sesiones'=>$sesiones,'totales'=>$totales]);

// ═══════════════════════════════════
// FLASHCARDS
// ═══════════════════════════════════
case 'bulk_insert_flashcards':
    $db = getDB();
    $cards = $input['flashcards'] ?? [];
    if (!$cards) respond(['error' => 'No cards'], 400);
    $stmt = $db->prepare("INSERT INTO flashcards (especialidad,pregunta,respuesta,imagen_url) VALUES (?,?,?,?)");
    $count = 0;
    foreach ($cards as $c) {
        $stmt->execute([$c['especialidad']??'General',$c['pregunta']??'',$c['respuesta']??'',$c['imagen']??'']);
        $count++;
    }
    respond(['inserted' => $count]);

case 'get_flashcards':
    $db = getDB();
    $uid    = $input['uid']        ?? '';
    $sp     = $input['especialidad']?? 'todas';
    $status = $input['status']     ?? 'todas';
    $diff   = $input['dificultad'] ?? 'todas';
    $modo   = $input['modo']       ?? 'normal';
    $sql = "SELECT f.*, COALESCE(fp.status,'NO SÉ') as status, COALESCE(fp.dificultad,'MODERADO') as dificultad_user, fp.next_review, fp.review_count FROM flashcards f LEFT JOIN flashcard_progreso fp ON fp.flashcard_id=f.id AND fp.usuario_id=? WHERE f.activa=1";
    $params = [$uid];
    if ($sp     !== 'todas') { $sql .= " AND f.especialidad=?";              $params[] = $sp; }
    if ($status !== 'todas') { $sql .= " AND COALESCE(fp.status,'NO SÉ')=?"; $params[] = $status; }
    if ($diff   !== 'todas') { $sql .= " AND COALESCE(fp.dificultad,'MODERADO')=?"; $params[] = $diff; }
    if ($modo   === 'repaso') { $sql .= " AND (fp.next_review IS NULL OR fp.next_review<=NOW())"; }
    $sql .= " ORDER BY RAND()";
    $stmt = $db->prepare($sql);
    $stmt->execute($params);
    respond($stmt->fetchAll());

case 'update_flashcard_progreso':
    $db = getDB();
    $uid  = $input['uid']          ?? '';
    $fid  = (int)($input['flashcard_id'] ?? 0);
    $status= $input['status']      ?? 'NO SÉ';
    $diff = $input['dificultad']   ?? 'MODERADO';
    $days = $input['days']         ?? 1;
    $next = date('Y-m-d H:i:s', strtotime("+{$days} days"));
    $prev = $db->prepare("SELECT status FROM flashcard_progreso WHERE usuario_id=? AND flashcard_id=?");
    $prev->execute([$uid,$fid]);
    $prevRow = $prev->fetch();
    $prevStatus = $prevRow ? $prevRow['status'] : null;
    $db->prepare("INSERT INTO flashcard_progreso (usuario_id,flashcard_id,status,dificultad,next_review,review_count) VALUES (?,?,?,?,?,1) ON DUPLICATE KEY UPDATE status=VALUES(status),dificultad=VALUES(dificultad),next_review=VALUES(next_review),review_count=review_count+1")
       ->execute([$uid,$fid,$status,$diff,$next]);
    $db->prepare("INSERT INTO flashcard_historial (usuario_id,flashcard_id,status_anterior,status_nuevo,dificultad_nueva) VALUES (?,?,?,?,?)")
       ->execute([$uid,$fid,$prevStatus,$status,$diff]);
    respond(['ok' => true]);

case 'get_flashcard_historial':
    $db = getDB();
    $uid = $input['uid'] ?? '';
    $fid = $input['flashcard_id'] ?? null;
    if (!$uid) respond([]);
    $sql = "SELECT h.*, f.pregunta FROM flashcard_historial h JOIN flashcards f ON f.id=h.flashcard_id WHERE h.usuario_id=?";
    $params = [$uid];
    if ($fid) { $sql .= " AND h.flashcard_id=?"; $params[] = $fid; }
    $sql .= " ORDER BY h.created_at DESC LIMIT 100";
    $stmt = $db->prepare($sql);
    $stmt->execute($params);
    respond($stmt->fetchAll());

case 'get_flashcard_stats':
    $db = getDB();
    $uid = $input['uid'] ?? '';
    if (!$uid) respond([]);
    $stmt = $db->prepare("SELECT f.especialidad, COALESCE(fp.status,'NO SÉ') as status, COUNT(*) as total FROM flashcards f LEFT JOIN flashcard_progreso fp ON fp.flashcard_id=f.id AND fp.usuario_id=? WHERE f.activa=1 GROUP BY f.especialidad, COALESCE(fp.status,'NO SÉ')");
    $stmt->execute([$uid]);
    respond($stmt->fetchAll());

// ═══════════════════════════════════
// IA PREGUNTAS
// ═══════════════════════════════════
case 'save_preguntas_ia':
    $db = getDB();
    $pqs   = $input['preguntas'] ?? [];
    $libro = $input['fuente']    ?? 'Libro';
    $stmt  = $db->prepare("INSERT INTO preguntas_ia (especialidad,tema,pregunta,alternativa_a,alternativa_b,alternativa_c,alternativa_d,alternativa_e,respuesta_correcta,explicacion,dificultad,fuente_libro) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)");
    $count = 0;
    foreach ($pqs as $q) {
        $stmt->execute([$q['especialidad']??'General',$q['tema']??'',$q['pregunta']??'',$q['a']??'',$q['b']??'',$q['c']??'',$q['d']??'',$q['e']??'',$q['correcta']??'A',$q['explicacion']??'',$q['dificultad']??'MODERADO',$libro]);
        $count++;
    }
    respond(['inserted' => $count]);

case 'get_preguntas_ia':
    $db = getDB();
    $aprobada = isset($input['aprobada']) ? (int)$input['aprobada'] : -1;
    $sql = "SELECT * FROM preguntas_ia WHERE 1=1";
    $params = [];
    if ($aprobada >= 0) { $sql .= " AND aprobada=?"; $params[] = $aprobada; }
    $sql .= " ORDER BY created_at DESC LIMIT 100";
    $stmt = $db->prepare($sql);
    $stmt->execute($params);
    respond($stmt->fetchAll());

case 'aprobar_pregunta_ia':
    $db = getDB();
    $id  = (int)($input['id'] ?? 0);
    $stmt_ia = $db->prepare("SELECT * FROM preguntas_ia WHERE id=?");
    $stmt_ia->execute([$id]);
    $row = $stmt_ia->fetch();
    if ($row) {
        $db->prepare("INSERT INTO preguntas (especialidad,tema,pregunta,alternativa_a,alternativa_b,alternativa_c,alternativa_d,alternativa_e,respuesta_correcta,largo,dificultad,fuente) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)")
           ->execute([$row['especialidad'],$row['tema'],$row['pregunta'],$row['alternativa_a'],$row['alternativa_b'],$row['alternativa_c'],$row['alternativa_d'],$row['alternativa_e'],$row['respuesta_correcta'],$row['explicacion'],$row['dificultad'],$row['fuente_libro']]);
        $db->prepare("UPDATE preguntas_ia SET aprobada=1 WHERE id=?")->execute([$id]);
    }
    respond(['ok' => true]);


// ═══════════════════════════════════════
// METAS DIARIAS
// ═══════════════════════════════════════
case 'get_meta_hoy':
    $db = getDB();
    $uid = $input['uid'] ?? '';
    if (!$uid) respond([]);
    $today = date('Y-m-d');
    $stmt = $db->prepare("SELECT * FROM metas_diarias WHERE usuario_id=? AND fecha=?");
    $stmt->execute([$uid, $today]);
    $meta = $stmt->fetch();
    // Get user's configured meta
    $uStmt = $db->prepare("SELECT meta_diaria FROM usuarios WHERE id=?");
    $uStmt->execute([$uid]);
    $uRow = $uStmt->fetch();
    $metaVal = $uRow['meta_diaria'] ?? 100;
    if (!$meta) {
        // Seed today's count from actual respuestas table
        $todayStats = $db->prepare("SELECT COUNT(*) as total, SUM(es_correcta) as correctas FROM respuestas WHERE usuario_id=? AND DATE(created_at)=?");
        $todayStats->execute([$uid, $today]);
        $ts = $todayStats->fetch();
        $real = (int)($ts['total'] ?? 0);
        $corr = (int)($ts['correctas'] ?? 0);
        $inco = $real - $corr;
        $alcanzada = $real >= $metaVal ? 1 : 0;
        $db->prepare("INSERT INTO metas_diarias (usuario_id,fecha,meta_preguntas,realizadas,correctas,incorrectas,meta_alcanzada) VALUES (?,?,?,?,?,?,?)")
           ->execute([$uid,$today,$metaVal,$real,$corr,$inco,$alcanzada]);
        $meta = ['usuario_id'=>$uid,'fecha'=>$today,'meta_preguntas'=>$metaVal,'realizadas'=>$real,'correctas'=>$corr,'incorrectas'=>$inco,'meta_alcanzada'=>$alcanzada];
    }
    respond($meta);

case 'update_meta_hoy':
    $db = getDB();
    $uid = $input['uid'] ?? '';
    $correctas = (int)($input['correctas'] ?? 0);
    $incorrectas = (int)($input['incorrectas'] ?? 0);
    if (!$uid) respond(['error'=>'uid required']);
    $today = date('Y-m-d');
    // Get or create today's meta
    $stmt = $db->prepare("SELECT * FROM metas_diarias WHERE usuario_id=? AND fecha=?");
    $stmt->execute([$uid, $today]);
    $meta = $stmt->fetch();
    if (!$meta) {
        $uStmt = $db->prepare("SELECT meta_diaria FROM usuarios WHERE id=?");
        $uStmt->execute([$uid]);
        $uRow = $uStmt->fetch();
        $metaVal = $uRow['meta_diaria'] ?? 100;
        $db->prepare("INSERT INTO metas_diarias (usuario_id, fecha, meta_preguntas, realizadas, correctas, incorrectas) VALUES (?,?,?,?,?,?)")
           ->execute([$uid, $today, $metaVal, $correctas+$incorrectas, $correctas, $incorrectas]);
    } else {
        $newReal = $meta['realizadas'] + $correctas + $incorrectas;
        $newCorr = $meta['correctas'] + $correctas;
        $newInco = $meta['incorrectas'] + $incorrectas;
        $alcanzada = $newReal >= $meta['meta_preguntas'] ? 1 : 0;
        $db->prepare("UPDATE metas_diarias SET realizadas=?, correctas=?, incorrectas=?, meta_alcanzada=? WHERE usuario_id=? AND fecha=?")
           ->execute([$newReal, $newCorr, $newInco, $alcanzada, $uid, $today]);
    }
    respond(['ok'=>true]);

case 'get_meta_historial':
    $db = getDB();
    $uid = $input['uid'] ?? '';
    $days = (int)($input['days'] ?? 30);
    if (!$uid) respond([]);
    $stmt = $db->prepare("SELECT * FROM metas_diarias WHERE usuario_id=? ORDER BY fecha DESC LIMIT ?");
    $stmt->execute([$uid, $days]);
    respond($stmt->fetchAll());

case 'set_meta_diaria':
    $db = getDB();
    $uid = $input['uid'] ?? '';
    $meta = (int)($input['meta'] ?? 100);
    if (!$uid) respond(['error'=>'uid required']);
    $db->prepare("UPDATE usuarios SET meta_diaria=? WHERE id=?")->execute([$meta, $uid]);
    respond(['ok'=>true]);

case 'get_racha_meta':
    $db = getDB();
    $uid = $input['uid'] ?? '';
    if (!$uid) respond(['racha'=>0]);
    $stmt = $db->prepare("SELECT fecha, meta_alcanzada FROM metas_diarias WHERE usuario_id=? ORDER BY fecha DESC LIMIT 90");
    $stmt->execute([$uid]);
    $rows = $stmt->fetchAll();
    $racha = 0;
    $today = new DateTime();
    foreach ($rows as $row) {
        $diff = $today->diff(new DateTime($row['fecha']))->days;
        if ($diff == $racha && $row['meta_alcanzada']) $racha++;
        elseif ($diff > $racha) break;
    }
    respond(['racha'=>$racha]);

// ═══════════════════════════════════════
// PERFIL DE CONOCIMIENTO
// ═══════════════════════════════════════
case 'recalcular_tema_stats':
    $db = getDB();
    $uid = $input['uid'] ?? '';
    if (!$uid) respond(['error'=>'uid required']);
    // Delete old stats for this user
    $db->prepare("DELETE FROM usuario_tema_stats WHERE usuario_id=?")->execute([$uid]);
    // Recalculate from respuestas
    $sql = "INSERT INTO usuario_tema_stats (usuario_id, especialidad, tema, total_respuestas, correctas, incorrectas, porcentaje)
            SELECT r.usuario_id, p.especialidad, p.tema,
                   COUNT(*) as total,
                   SUM(r.es_correcta) as correctas,
                   SUM(1-r.es_correcta) as incorrectas,
                   ROUND(SUM(r.es_correcta)/COUNT(*)*100, 2) as porcentaje
            FROM respuestas r
            JOIN preguntas p ON p.id = r.pregunta_id
            WHERE r.usuario_id = ?
            GROUP BY r.usuario_id, p.especialidad, p.tema";
    $db->prepare($sql)->execute([$uid]);
    respond(['ok'=>true]);

case 'get_perfil_conocimiento':
    $db = getDB();
    $uid = $input['uid'] ?? '';
    if (!$uid) respond([]);
    // Check if stats table has data, if not recalculate
    $count = $db->prepare("SELECT COUNT(*) FROM usuario_tema_stats WHERE usuario_id=?");
    $count->execute([$uid]);
    if ($count->fetchColumn() == 0) {
        // Auto-seed from respuestas
        $db->prepare("DELETE FROM usuario_tema_stats WHERE usuario_id=?")->execute([$uid]);
        $db->prepare("INSERT INTO usuario_tema_stats (usuario_id,especialidad,tema,total_respuestas,correctas,incorrectas,porcentaje)
            SELECT r.usuario_id, p.especialidad, COALESCE(NULLIF(p.tema,''),'General') as tema,
                COUNT(*) as total, SUM(r.es_correcta) as correctas, SUM(1-r.es_correcta) as incorrectas,
                ROUND(SUM(r.es_correcta)/COUNT(*)*100,2) as porcentaje
            FROM respuestas r JOIN preguntas p ON p.id=r.pregunta_id
            WHERE r.usuario_id=? GROUP BY r.usuario_id, p.especialidad, COALESCE(NULLIF(p.tema,''),'General')")
            ->execute([$uid]);
    }
    // Per especialidad
    $stmt = $db->prepare("SELECT especialidad,
        SUM(total_respuestas) as total,
        SUM(correctas) as correctas,
        ROUND(SUM(correctas)/NULLIF(SUM(total_respuestas),0)*100,1) as porcentaje
        FROM usuario_tema_stats WHERE usuario_id=?
        GROUP BY especialidad ORDER BY porcentaje DESC");
    $stmt->execute([$uid]);
    $por_esp = $stmt->fetchAll();
    // 7 peores temas por especialidad
    $peores = [];
    foreach (array_unique(array_column($por_esp,'especialidad')) as $esp) {
        $stmt2 = $db->prepare("SELECT tema,total_respuestas,correctas,incorrectas,porcentaje
            FROM usuario_tema_stats WHERE usuario_id=? AND especialidad=? AND total_respuestas>=1
            ORDER BY porcentaje ASC LIMIT 7");
        $stmt2->execute([$uid,$esp]);
        $temas = $stmt2->fetchAll();
        if ($temas) $peores[$esp] = $temas;
    }
    respond(['por_especialidad'=>$por_esp,'peores_temas'=>$peores]);

// ═══════════════════════════════════════
// MÉTRICAS DE PREGUNTAS
// ═══════════════════════════════════════
case 'actualizar_metricas_pregunta':
    $db = getDB();
    $pid = (int)($input['pregunta_id'] ?? 0);
    if (!$pid) respond(['error'=>'pregunta_id required']);
    $stmt = $db->prepare("SELECT COUNT(*) as total, SUM(es_correcta) as aciertos FROM respuestas WHERE pregunta_id=?");
    $stmt->execute([$pid]);
    $row = $stmt->fetch();
    $total = (int)$row['total'];
    $aciertos = (int)$row['aciertos'];
    $pct = $total > 0 ? round($aciertos/$total*100, 2) : 0;
    $diff = $pct >= 70 ? 'FÁCIL' : ($pct >= 40 ? 'MODERADO' : 'DIFÍCIL');
    $db->prepare("INSERT INTO pregunta_metricas (pregunta_id,total_respuestas,total_aciertos,porcentaje_acierto,dificultad_real) VALUES (?,?,?,?,?) ON DUPLICATE KEY UPDATE total_respuestas=VALUES(total_respuestas),total_aciertos=VALUES(total_aciertos),porcentaje_acierto=VALUES(porcentaje_acierto),dificultad_real=VALUES(dificultad_real),updated_at=NOW()")
       ->execute([$pid,$total,$aciertos,$pct,$diff]);
    respond(['ok'=>true,'porcentaje'=>$pct,'dificultad_real'=>$diff]);

case 'count_preguntas':
    $db = getDB();
    $count = $db->query("SELECT COUNT(*) FROM preguntas WHERE activa=1")->fetchColumn();
    respond(['count' => (int)$count]);

// ═══════════════════════════════════════
// PROXY CLAUDE API (evita exponer la API key en el frontend)
// ═══════════════════════════════════════
case 'claude_proxy':
    $db = getDB();
    $uid = $input['uid'] ?? '';
    $stmt_auth = $db->prepare("SELECT rol FROM usuarios WHERE id=?");
    $stmt_auth->execute([$uid]);
    $auth_row = $stmt_auth->fetch();
    if (!$auth_row || $auth_row['rol'] !== 'admin') respond(['error' => 'No autorizado'], 403);

    $apiKey = defined('ANTHROPIC_API_KEY') ? ANTHROPIC_API_KEY : '';
    if (!$apiKey) respond(['error' => 'API key no configurada en servidor'], 500);

    $prompt = $input['prompt'] ?? '';
    $model  = $input['model']  ?? 'claude-sonnet-4-20250514';
    $maxTok = min((int)($input['max_tokens'] ?? 4000), 8000);
    if (!$prompt) respond(['error' => 'prompt requerido'], 400);

    $ch = curl_init('https://api.anthropic.com/v1/messages');
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_POST           => true,
        CURLOPT_HTTPHEADER     => [
            'Content-Type: application/json',
            'x-api-key: ' . $apiKey,
            'anthropic-version: 2023-06-01',
        ],
        CURLOPT_POSTFIELDS => json_encode([
            'model'      => $model,
            'max_tokens' => $maxTok,
            'messages'   => [['role' => 'user', 'content' => $prompt]],
        ]),
        CURLOPT_TIMEOUT => 60,
    ]);
    $res  = curl_exec($ch);
    $code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);
    http_response_code($code);
    echo $res;
    exit();

default:
    respond(['error' => 'Action not found: ' . $action], 404);
}
