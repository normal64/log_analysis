import os
import re
import glob
import json
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
FILE_PATH = os.path.join(BASE_DIR, 'EventLog.xml')
REPORT_PATH = os.path.join(BASE_DIR, 'bugs_report_anon.txt')
CONFIG_DUMP_REL = os.path.normpath(os.path.join(BASE_DIR, '..', 'config-dump'))
TASKS_DIR = os.path.normpath(os.path.join(BASE_DIR, '..', 'tasks'))

INVALID_XML_CHARS = re.compile(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]')
SINGLE_LINE_USER_MSG = re.compile(r'^\{[^}]+\}:\s*.+$')
STACK_LINE_RE = re.compile(r'\{([^}]+)\((\d+)\)\}:(.*)$')
PROC_HEADER_RE = re.compile(r'^\s*(Процедура|Функция)\s+([А-ЯЁA-Z0-9_]+)', re.IGNORECASE)
DATE_ONLY_LINE_RE = re.compile(r'^\d{2}\.\d{2}\.\d{4}(?:\s+\d{1,2}:\d{2}(?::\d{2})?)?$')

UUID_RE = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', re.IGNORECASE)
QUOTED_RE = re.compile(r'["\'][^"\']+["\']')
DOC_NUM_RE = re.compile(r'\b[А-ЯЁA-Z0-9]{1,5}[-/]\d+[-/0-9]*\b', re.IGNORECASE)
BITRIX_TOKEN_RE = re.compile(r'(/rest/\d+/)[^/\s]+(/[^\s.]+)')

SYSTEM_USERS = {'администратор', 'система / фоновое', 'система', ''}

METADATA_DIRS = {
    'ОбщийМодуль': 'CommonModules',
    'Документ': 'Documents',
    'Справочник': 'Catalogs',
    'Обработка': 'DataProcessors',
    'Отчет': 'Reports',
    'РегистрСведений': 'InformationRegisters',
    'РегистрНакопления': 'AccumulationRegisters',
    'РегистрБухгалтерии': 'AccountingRegisters',
    'РегистрРасчета': 'CalculationRegisters',
    'ПланВидовХарактеристик': 'ChartsOfCharacteristicTypes',
    'ПланСчетов': 'ChartsOfAccounts',
    'ПланВидовРасчета': 'ChartsOfCalculationTypes',
    'ПланОбмена': 'ExchangePlans',
    'БизнесПроцесс': 'BusinessProcesses',
    'Задача': 'Tasks',
    'ЖурналДокументов': 'DocumentJournals',
    'Константа': 'Constants',
    'ОбщаяФорма': 'CommonForms',
    'ОбщаяКоманда': 'CommonCommands',
    'HTTPСервис': 'HTTPServices',
    'WebСервис': 'WebServices',
    'РегламентноеЗадание': 'ScheduledJobs',
}


def strip_ns(tag):
    return tag.split('}', 1)[-1] if '}' in tag else tag


def detect_config_name():
    """Определяет имя конфигурации из config-dump/Configuration.xml (если выгрузка есть)."""
    cfg_xml = os.path.join(CONFIG_DUMP_REL, 'Configuration.xml')
    if os.path.exists(cfg_xml):
        try:
            tree = ET.parse(cfg_xml)
            root = tree.getroot()
            for elem in root.iter():
                if strip_ns(elem.tag) == 'Name' and elem.text and elem.text.strip():
                    safe_name = re.sub(r'[^А-ЯЁA-Z0-9_-]', '', elem.text.strip(), flags=re.IGNORECASE)
                    if safe_name:
                        return safe_name
        except Exception:
            pass
    return None


def get_known_bugs_path(config_name):
    if config_name:
        named_path = os.path.join(BASE_DIR, f'known_bugs_{config_name}.json')
        legacy_path = os.path.join(BASE_DIR, 'known_bugs.json')
        if not os.path.exists(named_path) and os.path.exists(legacy_path):
            return legacy_path, named_path
        return named_path, named_path
    default_path = os.path.join(BASE_DIR, 'known_bugs.json')
    return default_path, default_path


def mask_word(word):
    if len(word) <= 2:
        return word + '*' if len(word) == 2 else word
    return word[:2] + '***'


def mask_full_name(full_name):
    if not full_name or full_name.strip().lower() in SYSTEM_USERS:
        return full_name or 'Система / Фоновое'
    parts = re.sub(r'([а-яё])([А-ЯЁ])', r'\1 \2', full_name.strip()).split()
    return " ".join(mask_word(p) for p in parts)


def sanitize_title(text):
    if not text:
        return text
    return BITRIX_TOKEN_RE.sub(r'\1***\2', text)


def extract_meaningful_title(lines):
    """Пропускает строки, содержащие только дату/время, и возвращает осмысленный заголовок."""
    for line in lines:
        cleaned = line.strip()
        if cleaned and not DATE_ONLY_LINE_RE.match(cleaned):
            return cleaned
    return lines[0] if lines else 'Без текста'


def build_anonymizer(root):
    raw_names = set()
    for elem in root.iter():
        if strip_ns(elem.tag) == 'UserName' and elem.text:
            name = elem.text.strip()
            if name.lower() not in SYSTEM_USERS:
                raw_names.add(name)

    replacements = {}
    for name in raw_names:
        replacements[name] = mask_full_name(name)
        parts = re.sub(r'([а-яё])([А-ЯЁ])', r'\1 \2', name).split()
        if parts and len(parts[0]) > 3:
            replacements[parts[0]] = mask_word(parts[0])

    sorted_keys = sorted(replacements.keys(), key=len, reverse=True)
    pattern = re.compile('|'.join(re.escape(k) for k in sorted_keys), re.IGNORECASE) if sorted_keys else None

    def anonymize_text(text):
        if not text:
            return text
        res = sanitize_title(text)
        if pattern:
            res = pattern.sub(lambda m: replacements.get(m.group(0), mask_word(m.group(0))), res)
        return res

    return anonymize_text


def make_signature(lines):
    """Единый ключ схлопывания для INDEX.md, DIAGNOSIS_REPORT.md и known_bugs.json."""
    first_line = extract_meaningful_title(lines)
    module_line = next((l for l in lines if STACK_LINE_RE.search(l)), '')

    if ':' in first_line and not first_line.startswith('{'):
        prefix, rest = first_line.split(':', 1)
        if len(prefix) >= 12 and rest.strip():
            first_line = prefix

    norm = re.sub(
        r'(менеджер объекта|объекта|реквизит|поля|свойства)\s+[А-ЯЁA-Z0-9_]+',
        r'\1 <OBJ>',
        first_line,
        flags=re.IGNORECASE,
    )
    norm = re.sub(r'\([^)]+\)', '(<VAL>)', norm)
    norm = UUID_RE.sub('<UUID>', norm)
    norm = QUOTED_RE.sub('"<STR>"', norm)
    norm = DOC_NUM_RE.sub('<NUM>', norm)
    norm = re.sub(r'\d+', 'N', norm)
    norm = re.sub(r'идентификатор\w*', 'идентификатор<X>', norm, flags=re.IGNORECASE)

    return f"{module_line}\n{norm}".strip() if module_line else norm.strip()


def resolve_1c_path(stack_location):
    ext_name = None
    if ' ' in stack_location:
        ext_name, stack_location = stack_location.split(' ', 1)
        ext_name = ext_name.strip()
        stack_location = stack_location.strip()

    parts = stack_location.split('.')
    if len(parts) < 2:
        return None

    meta_type = parts[0]
    base_folder = METADATA_DIRS.get(meta_type)
    if not base_folder:
        return None

    obj_name = parts[1]
    rel_path = None

    if meta_type == 'ОбщийМодуль':
        rel_path = f"{base_folder}/{obj_name}/Ext/Module.bsl"
    elif meta_type == 'ОбщаяФорма':
        rel_path = f"{base_folder}/{obj_name}/Ext/Form/Module.bsl"
    elif meta_type == 'ОбщаяКоманда':
        rel_path = f"{base_folder}/{obj_name}/Ext/CommandModule.bsl"
    elif len(parts) >= 3:
        sub_type = parts[2]
        if sub_type == 'МодульОбъекта':
            rel_path = f"{base_folder}/{obj_name}/Ext/ObjectModule.bsl"
        elif sub_type == 'МодульМенеджера':
            rel_path = f"{base_folder}/{obj_name}/Ext/ManagerModule.bsl"
        elif sub_type == 'МодульНабораЗаписей':
            rel_path = f"{base_folder}/{obj_name}/Ext/RecordSetModule.bsl"
        elif sub_type == 'Форма' and len(parts) >= 4:
            form_name = parts[3]
            rel_path = f"{base_folder}/{obj_name}/Forms/{form_name}/Ext/Form/Module.bsl"
        elif sub_type == 'Команда' and len(parts) >= 4:
            cmd_name = parts[3]
            rel_path = f"{base_folder}/{obj_name}/Commands/{cmd_name}/Ext/CommandModule.bsl"
        elif sub_type == 'Модуль':
            rel_path = f"{base_folder}/{obj_name}/Ext/Module.bsl"

    if not rel_path:
        return None

    candidates = []
    if ext_name:
        candidates.extend([
            f"Extensions/{ext_name}/{rel_path}",
            f"{ext_name}/{rel_path}",
            rel_path,
        ])
    else:
        candidates.append(rel_path)
        ext_root = os.path.join(CONFIG_DUMP_REL, 'Extensions')
        if os.path.isdir(ext_root):
            for entry in sorted(os.listdir(ext_root)):
                if os.path.isdir(os.path.join(ext_root, entry)):
                    candidates.append(f"Extensions/{entry}/{rel_path}")

    for candidate in candidates:
        full_check_path = os.path.normpath(os.path.join(CONFIG_DUMP_REL, candidate))
        if os.path.exists(full_check_path):
            return f"config-dump/{candidate}", True

    return f"config-dump/{candidates[0]}", False


def extract_bsl_context(bsl_rel_path, line_num_str, radius=5):
    """Извлекает имя процедуры/функции и компактный фрагмент кода ±radius строк вокруг места сбоя."""
    try:
        target_line = int(line_num_str)
    except ValueError:
        return None, None

    rel_inside_dump = bsl_rel_path.replace('config-dump/', '', 1)
    full_path = os.path.normpath(os.path.join(CONFIG_DUMP_REL, rel_inside_dump))
    if not os.path.exists(full_path):
        return None, None

    try:
        with open(full_path, 'r', encoding='utf-8-sig', errors='replace') as f:
            file_lines = f.read().splitlines()
    except Exception:
        return None, None

    total_lines = len(file_lines)
    if target_line < 1 or target_line > total_lines:
        return None, None

    proc_name = None
    for idx in range(target_line - 1, -1, -1):
        m = PROC_HEADER_RE.match(file_lines[idx])
        if m:
            directive = ""
            if idx > 0 and file_lines[idx - 1].strip().startswith('&'):
                directive = f"{file_lines[idx - 1].strip()} "
            proc_name = f"{directive}{m.group(1)} {m.group(2)}()"
            break

    start_idx = max(0, target_line - 1 - radius)
    end_idx = min(total_lines, target_line + radius)

    snippet_lines = []
    for i in range(start_idx, end_idx):
        curr_num = i + 1
        marker = ">>>" if curr_num == target_line else "   "
        snippet_lines.append(f"{marker} {curr_num:5d} | {file_lines[i]}")

    return proc_name, "\n".join(snippet_lines)


def extract_stack_targets(lines):
    targets = []
    seen = set()
    for line in lines:
        m = STACK_LINE_RE.search(line)
        if m:
            loc, line_num, code_snippet = m.group(1), m.group(2), m.group(3).strip()
            resolved = resolve_1c_path(loc)
            if resolved:
                bsl_path, exists = resolved
                key = (bsl_path, line_num)
                if key not in seen:
                    seen.add(key)
                    proc_name, code_block = (None, None)
                    if exists:
                        proc_name, code_block = extract_bsl_context(bsl_path, line_num, radius=5)
                    targets.append({
                        'bsl_path': bsl_path,
                        'line': line_num,
                        'exists': exists,
                        'snippet': code_snippet,
                        'raw_loc': loc,
                        'proc_name': proc_name,
                        'code_block': code_block,
                    })
    return targets


def is_external_dataproc_error(lines):
    """Проверяет, что верхний кадр стека относится к внешней обработке/отчету."""
    for line in lines:
        m = STACK_LINE_RE.search(line)
        if m:
            loc = m.group(1).strip()
            if loc.startswith(('ВнешняяОбработка.', 'ВнешнийОтчет.')):
                return True
            break
    return False


def is_user_validation_error(comment_text):
    text_lower = comment_text.lower()
    lines = [l.strip() for l in comment_text.split('\n') if l.strip()]

    if not lines:
        return True

    # Отсекаем отладочные ошибки консоли запросов и внешние модули Контур.Диадок / КонтурЭДО
    if any(ext in text_lower for ext in [
        'внешняяобработка.консользапросовуф.',
        'внешняяобработка.контурдиадок',
        'внешняяобработка.контурэдо.',
    ]):
        return True

    # Отсекаем пользовательские ошибки валидации документов в Диадоке
    if 'выполнение операции: валидация документов' in text_lower:
        return True

    # Штатный диалог безопасности платформы при открытии внешних обработок/отчетов
    if 'предупреждение безопасности' in text_lower and any(ext in text_lower for ext in ['.epf', '.erf']):
        return True

    if 'исключениевызванноеизвстроенногоязыка' in text_lower:
        return True
    if any(k in text_lower for k in ['нарушениеправдоступа', 'недостаточно прав', 'ошибка совместного доступа к файлу']):
        return True
    if len(lines) <= 2 and SINGLE_LINE_USER_MSG.match(lines[0]):
        return True
    if 'не удалось провести "' in text_lower:
        return True

    if re.search(r'задание на приемку\s+.*?\s+завершено,\s*изменения невозможны', text_lower):
        return True

    user_messages = [
        'запрет продаж', 'период документа закрыт', 'не заполнено', 'не заполнен',
        'документ уже в бегунке', 'запрещено менять', 'слишком сложный поисковый запрос',
        'пересекаются элементы отбора', 'необходимо установить закупочные цены',
    ]
    return any(msg in text_lower for msg in user_messages)


def load_known_bugs(path):
    if os.path.exists(path):
        try:
            with open(path, 'r', encoding='utf-8') as f:
                return json.load(f)
        except Exception:
            return {}
    return {}


def save_known_bugs(path, known_bugs):
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(known_bugs, f, ensure_ascii=False, indent=2)


def format_users_summary(user_counter):
    sorted_users = sorted(user_counter.items(), key=lambda x: (-x[1], x[0]))
    formatted = [f"{u} ({c})" for u, c in sorted_users]
    return f"затронуто {len(sorted_users)}: " + ", ".join(formatted)


def main():
    if not os.path.exists(FILE_PATH):
        print(f"Файл {FILE_PATH} не найден!")
        return

    config_name = detect_config_name()
    read_kb_path, write_kb_path = get_known_bugs_path(config_name)

    with open(FILE_PATH, 'r', encoding='utf-8-sig', errors='replace') as f:
        clean_xml = INVALID_XML_CHARS.sub('', f.read())

    root = ET.fromstring(clean_xml)
    anonymize = build_anonymizer(root)
    known_bugs = load_known_bugs(read_kb_path)

    unique_errors = {}
    error_counts = Counter()
    error_variants = defaultdict(list)
    total_events = 0

    for elem in root.iter():
        if strip_ns(elem.tag) == 'Event':
            data = {strip_ns(child.tag): (child.text or '').strip() for child in elem}
            if 'Level' not in data:
                continue
            total_events += 1
            if data.get('Level') == 'Error':
                comment_text = data.get('Comment') or ''
                if comment_text and not is_user_validation_error(comment_text):
                    lines = [l.strip() for l in comment_text.split('\n') if l.strip()]
                    first_line = extract_meaningful_title(lines)
                    signature = make_signature(lines)

                    error_counts[signature] += 1
                    anon_first = anonymize(first_line)
                    if anon_first not in error_variants[signature] and len(error_variants[signature]) < 10:
                        error_variants[signature].append(anon_first)

                    raw_user = data.get('UserName') or 'Система / Фоновое'
                    masked_user = mask_full_name(raw_user)
                    event_dt = data.get('Date', '')
                    app_name = data.get('ApplicationPresentation', '') or 'Не указано'
                    computer_name = data.get('Computer', '') or data.get('ServerName', '') or ''
                    event_pres = data.get('EventPresentation', '') or data.get('Event', '') or ''
                    meta_pres = data.get('MetadataPresentation', '') or data.get('Metadata', '') or ''
                    data_pres = data.get('DataPresentation', '') or ''
                    data_raw = data.get('Data', '') or ''

                    data_sample = ''
                    if data_pres and data_raw and data_raw != data_pres:
                        data_sample = f"{anonymize(data_pres)} (`{data_raw}`)"
                    elif data_pres:
                        data_sample = anonymize(data_pres)
                    elif data_raw:
                        data_sample = f"`{data_raw}`"

                    if signature not in unique_errors:
                        anon_lines = [anonymize(l) for l in lines[:18]]
                        unique_errors[signature] = {
                            'title': anon_first,
                            'first_dt': event_dt,
                            'last_dt': event_dt,
                            'users': Counter({masked_user: 1}),
                            'apps': Counter({app_name: 1}),
                            'computers': set([computer_name]) if computer_name else set(),
                            'events': set([event_pres]) if event_pres else set(),
                            'metadatas': set([meta_pres]) if meta_pres else set(),
                            'data_samples': [data_sample] if data_sample else [],
                            'details': "\n".join(anon_lines),
                            'targets': extract_stack_targets(lines),
                            'is_external_dp': is_external_dataproc_error(lines),
                        }
                    else:
                        info = unique_errors[signature]
                        info['users'][masked_user] += 1
                        info['apps'][app_name] += 1
                        if computer_name:
                            info['computers'].add(computer_name)
                        if event_pres:
                            info['events'].add(event_pres)
                        if meta_pres:
                            info['metadatas'].add(meta_pres)
                        if data_sample and data_sample not in info['data_samples'] and len(info['data_samples']) < 5:
                            info['data_samples'].append(data_sample)
                        if event_dt:
                            if not info['first_dt'] or event_dt < info['first_dt']:
                                info['first_dt'] = event_dt
                            if not info['last_dt'] or event_dt > info['last_dt']:
                                info['last_dt'] = event_dt

    new_bugs_count = 0
    now_str = datetime.now().strftime('%Y-%m-%d %H:%M')

    for sig, count in error_counts.items():
        info = unique_errors[sig]
        event_date = info['first_dt'] or now_str
        last_date = info['last_dt'] or event_date
        if sig not in known_bugs:
            info['is_new'] = True
            info['first_seen'] = event_date
            new_bugs_count += 1
            known_bugs[sig] = {
                'title': info['title'],
                'first_seen': event_date,
                'last_seen': last_date,
                'total_seen_count': count,
            }
        else:
            info['is_new'] = False
            info['first_seen'] = known_bugs[sig].get('first_seen', event_date)
            known_bugs[sig]['last_seen'] = last_date
            known_bugs[sig]['total_seen_count'] = known_bugs[sig].get('total_seen_count', 0) + count

    save_known_bugs(write_kb_path, known_bugs)

    sorted_bugs = sorted(
        error_counts.items(),
        key=lambda item: (not unique_errors[item[0]]['is_new'], -item[1])
    )

    cfg_label = f" [{config_name}]" if config_name else ""
    summary_lines = [
        f"Конфигурация{cfg_label} | Всего событий в ЖР: {total_events} | Уникальных ошибок: {len(unique_errors)} | Новых [NEW!]: {new_bugs_count}\n",
        "=" * 70,
    ]
    for sig, count in sorted_bugs:
        info = unique_errors[sig]
        badge = "[NEW!] " if info['is_new'] else f"(Впервые: {info['first_seen']}) "
        users_str = format_users_summary(info['users'])
        summary_lines.append(f"ПОВТОРЕНИЙ: {count} | {badge}{info['first_dt']} — {info['last_dt']} | Пользователи ({users_str})")
        if info['events']:
            summary_lines.append("Событие: " + ", ".join(sorted(info['events'])))
        if info['data_samples']:
            summary_lines.append("Данные: " + "; ".join(info['data_samples']))
        summary_lines.append(info['details'])
        variants = error_variants[sig]
        if len(variants) > 1:
            summary_lines.append("Варианты: " + " | ".join(variants))
        summary_lines.append("-" * 70)

    with open(REPORT_PATH, 'w', encoding='utf-8') as out:
        out.write("\n".join(summary_lines))

    os.makedirs(TASKS_DIR, exist_ok=True)
    for old_file in glob.glob(os.path.join(TASKS_DIR, 'bug_*.md')):
        os.remove(old_file)

    title_suffix = f" — {config_name}" if config_name else ""
    index_lines = [
        f"# Сводка технических ошибок из ЖР 1С{title_suffix}\n",
        f"Всего событий в ЖР: **{total_events}** | Уникальных ошибок: **{len(unique_errors)}** | Новых после прошлых проверок: **{new_bugs_count}**\n",
        "| Файл задачи | Статус | Повторений | Пользователей | Ошибка | Целевой модуль |",
        "| :--- | :---: | :---: | :---: | :--- | :--- |",
    ]

    report_lines = [
        f"# Сводный отчёт по техническим ошибкам ЖР 1С{title_suffix}\n",
        f"Всего событий в ЖР: **{total_events}** | Уникальных ошибок: **{len(unique_errors)}** | Новых: **{new_bugs_count}**\n",
    ]

    for idx, (sig, count) in enumerate(sorted_bugs, start=1):
        info = unique_errors[sig]
        bug_filename = f"bug_{idx:02d}.md"
        bug_filepath = os.path.join(TASKS_DIR, bug_filename)

        status_badge = "**[NEW!]**" if info['is_new'] else f"с {info['first_seen'][:10]}"
        title_prefix = "🆕 [NEW!] " if info['is_new'] else "♻️ "
        status_text = (
            f"🆕 Новая ошибка (впервые: {info['first_seen']})"
            if info['is_new']
            else f"♻️ Известная ошибка (впервые: {info['first_seen']})"
        )

        period_str = (
            f"{info['first_dt']} — {info['last_dt']}"
            if info['first_dt'] != info['last_dt']
            else info['first_dt']
        )
        users_str = format_users_summary(info['users'])
        apps_str = ", ".join(f"{a} ({c})" for a, c in info['apps'].most_common())
        comp_str = f" | Сервер/ПК: `{', '.join(sorted(info['computers']))}`" if info['computers'] else ""

        card_body = [
            f"## Задача #{idx:02d}: {title_prefix}{info['title']} (Повторений: {count})\n",
            f"- **Статус:** {status_text}",
            f"- **Период в текущей выгрузке:** {period_str}",
            f"- **Пользователи:** {users_str}",
            f"- **Приложение / Компьютер:** {apps_str}{comp_str}",
        ]

        if info['events'] or info['metadatas']:
            ev_part = f"`{', '.join(sorted(info['events']))}`" if info['events'] else "не указано"
            md_part = f" | Метаданные: `{', '.join(sorted(info['metadatas']))}`" if info['metadatas'] else ""
            card_body.append(f"- **Событие ЖР:** {ev_part}{md_part}")

        if info['data_samples']:
            card_body.append(f"- **Данные / Объекты (примеры из ЖР):** {'; '.join(info['data_samples'])}")

        if info['targets']:
            first_target = info['targets'][0]
            proc_part = f", `{first_target['proc_name']}`" if first_target.get('proc_name') else ""
            card_body.append(
                f"- **Место в конфигурации:** `{first_target['raw_loc']}`{proc_part}, строка **{first_target['line']}** (`{first_target['bsl_path']}:{first_target['line']}`)"
            )
            primary_target = f"`{first_target['bsl_path']}:{first_target['line']}`"
        elif info['is_external_dp']:
            card_body.append("- **Место в конфигурации:** `Внешняя обработка / внешний отчёт (не входит в состав конфигурации)`")
            primary_target = "Внешняя обработка"
        else:
            card_body.append("- **Место в конфигурации:** `Инфраструктура / Сервер / Внешний сервис`")
            primary_target = "Инфраструктура / Сервер"

        card_body.extend([
            "\n**Комментарий / Стек из ЖР:**",
            "```text",
            info['details'],
            "```",
        ])

        variants = error_variants[sig]
        if len(variants) > 1:
            card_body.append("\n**Примеры вариаций сообщения из ЖР:**")
            for v in variants[:5]:
                card_body.append(f"- `{v}`")

        if info['targets']:
            has_code = False
            for t in info['targets']:
                if t.get('code_block') and not has_code:
                    proc_label = f" — `{t['proc_name']}`" if t.get('proc_name') else ""
                    card_body.extend([
                        f"\n**Участок кода (`{t['bsl_path']}:{t['line']}`{proc_label}):**",
                        "```bsl",
                        t['code_block'],
                        "```",
                    ])
                    has_code = True

            if len(info['targets']) > 1:
                card_body.append("\n**Цепочка вызовов по стеку:**")
                for t in info['targets']:
                    st = "найден в выгрузке" if t['exists'] else "нет в выгрузке"
                    p_lbl = f" (`{t['proc_name']}`)" if t.get('proc_name') else ""
                    card_body.append(f"- `{t['bsl_path']}:{t['line']}`{p_lbl} — {st}")

        card_body.append("\n---\n")

        with open(bug_filepath, 'w', encoding='utf-8') as bf:
            bf.write(f"# {card_body[0][3:]}" + "\n".join(card_body[1:]))

        report_lines.extend(card_body)

        short_title = info['title'][:65].replace('|', '/')
        index_lines.append(
            f"| `{bug_filename}` | {status_badge} | {count} | {len(info['users'])} | {short_title} | {primary_target} |"
        )

    index_path = os.path.join(TASKS_DIR, 'INDEX.md')
    with open(index_path, 'w', encoding='utf-8') as idxf:
        idxf.write("\n".join(index_lines))

    diag_path = os.path.join(TASKS_DIR, 'DIAGNOSIS_REPORT.md')
    with open(diag_path, 'w', encoding='utf-8') as diagf:
        diagf.write("\n".join(report_lines))

    print(f"Конфигурация: {config_name or 'не определена'} | База знаний: {write_kb_path}")
    print(f"Обработано событий: {total_events} | Уникальных ошибок: {len(unique_errors)} | Новых [NEW!]: {new_bugs_count}")
    print(f"Сводный отчёт: {diag_path}")


if __name__ == '__main__':
    main()
