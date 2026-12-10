import sqlite3, shutil, uuid
from pathlib import Path
import hashlib, json, csv, threading, time
from datetime import datetime, timezone
import serial
import os, queue, re, sys

# Store case data alongside the executable, never in the extraction directory.
BASE = Path(sys.executable if getattr(sys, 'frozen', False) else __file__).resolve().parent
ASSETS = Path(__file__).resolve().parent
EVIDENCE = BASE / 'Evidence'
REPORTS = BASE / 'Reports'
MANIFEST = REPORTS / 'original_hashes.json'
EVIDENCE.mkdir(exist_ok=True)
REPORTS.mkdir(exist_ok=True)

def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1048576), b''):
            h.update(chunk)
    return h.hexdigest()

def files():
    return {str(p.relative_to(EVIDENCE)): p for p in sorted(EVIDENCE.rglob('*')) if p.is_file() and not p.is_symlink()}

def inventory():
    paths = files()
    records = json.loads(MANIFEST.read_text(encoding='utf-8'))['files'] if MANIFEST.exists() else []
    rows = []
    for record in records:
        name = record['file']
        present = paths.pop(name, None) is not None
        rows.append((name, record['sha256'], '', 'PENDING' if present else 'MISSING', '', ''))
    for name in paths:
        rows.append((name, '', '', 'NEW' if MANIFEST.exists() else 'UNBASELINED', '', ''))
    return rows


def hardware(port, command):
    with serial.Serial(port, 921600, timeout=3) as s:
        time.sleep(2)
        s.reset_input_buffer()
        s.write(b'STATUS\n')
        if s.readline().decode(errors='replace').strip() != 'ESP32 STATUS: ONLINE':
            raise RuntimeError('ESP32 did not respond to STATUS')
        if command == 'STATUS':
            return 'ESP32 STATUS: ONLINE'
        s.write((command+'\n').encode())
        reply = s.readline().decode(errors='replace').strip()
        expected = {'PASS':'EVIDENCE INTEGRITY: VERIFIED','FAIL':'WARNING: EVIDENCE MODIFIED'}[command]
        if reply != expected:
            raise RuntimeError('Unexpected hardware response: '+repr(reply))
        return reply

def baseline():
    paths = files()
    if not paths: raise RuntimeError('Evidence folder is empty')
    records = [{'file': n, 'sha256': digest(p), 'size_bytes': p.stat().st_size} for n,p in paths.items()]
    with MANIFEST.open('x', encoding='utf-8') as f:
        json.dump({'created_utc': datetime.now(timezone.utc).isoformat(), 'algorithm':'SHA-256','files':records}, f, indent=2)
    return inventory(), 'Baseline saved. Existing baselines are never overwritten.'

def dual_digest(p, s, progress=None):
    size = p.stat().st_size
    if size > 999999999: raise RuntimeError('File exceeds firmware limit')
    h = hashlib.sha256()
    s.write(f'HASH {size}\n'.encode())
    if s.readline().decode(errors='replace').strip() != 'READY':
        raise RuntimeError('ESP32 hashing engine not ready')
    remaining = size
    with p.open('rb') as f:
        while remaining:
            chunk = f.read(min(1024, remaining))
            if not chunk: raise RuntimeError('File size changed during transfer')
            h.update(chunk)
            if s.write(chunk) != len(chunk): raise RuntimeError('Incomplete transfer')
            remaining -= len(chunk)
            if progress: progress(len(chunk))
        if f.read(1): raise RuntimeError('File size changed during transfer')
    s.flush()
    reply = s.readline().decode(errors='replace').strip()
    if not re.fullmatch(r'SHA256:[0-9a-f]{64}', reply):
        raise RuntimeError('Invalid hardware hash: '+repr(reply))
    return h.hexdigest(), reply[7:]

def verify(port, progress=None):
    records = json.loads(MANIFEST.read_text(encoding='utf-8'))['files']
    if not records: raise RuntimeError('Baseline is empty')
    paths=files(); rows=[]; fault=''; stamp=datetime.now(timezone.utc).isoformat()
    with serial.Serial(port,921600,timeout=15,write_timeout=15) as s:
        time.sleep(2); s.reset_input_buffer(); s.write(b'STATUS\n')
        if s.readline().decode(errors='replace').strip() != 'ESP32 STATUS: ONLINE':
            raise RuntimeError('ESP32 did not respond')
        targets=[(r['file'],r['sha256'],paths.pop(r['file'],None)) for r in records]
        targets.extend((n,'',p) for n,p in paths.items())
        sizes = [p.stat().st_size if p is not None else 0 for _,_,p in targets]
        total = sum(sizes); sent = 0; started = time.monotonic(); last = 0
        for index,(n,original,p) in enumerate(targets):
            file_sent = 0
            def emit(phase, force=False):
                nonlocal last
                now=time.monotonic()
                if progress and (force or now-last>=0.1):
                    elapsed=now-started; rate=sent/max(elapsed,0.001)
                    progress(dict(name=n, index=index, count=len(targets), sent=sent, total=total, file_sent=file_sent, size=sizes[index], elapsed=elapsed, rate=rate, phase=phase))
                    last=now
            def transferred(amount):
                nonlocal sent,file_sent
                sent+=amount; file_sent+=amount; emit('Transferring')
            emit('Preparing',True)
            current=hw=''
            if p is None: status='MISSING'
            elif fault: status='ERROR'
            else:
                try:
                    current,hw=dual_digest(p,s,transferred)
                    status='MISMATCH' if current!=hw else ('NEW' if not original else ('PASS' if current==original else 'FAIL'))
                except Exception as e:
                    fault=str(e); status='ERROR'
            rows.append((n,original,current,status,stamp,hw))
            emit(status,True)
        if fault: reply='Hardware unavailable: '+fault
        elif all(r[3]=='PASS' for r in rows): reply='ESP32 STATUS: ONLINE | All three hashes match'
        else: reply='ESP32 STATUS: ONLINE | Integrity flags detected'
    report=REPORTS / ('dual_verification_'+datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S_%f')+'.csv')
    with report.open('x',newline='',encoding='utf-8') as f:
        w=csv.writer(f); w.writerow(['file','original_sha256','current_sha256','status','verified_utc','esp32_sha256']); w.writerows(rows)
    return rows, reply+' | Report: '+report.name

# Case storage is separate from the legacy workspace.
CASES = BASE / 'Cases'
CASES.mkdir(exist_ok=True)
DB = CASES / 'investigations.sqlite3'
active_case = None

def db():
    c = sqlite3.connect(DB)
    c.execute('CREATE TABLE IF NOT EXISTS cases (id TEXT PRIMARY KEY, title TEXT, investigator TEXT, created TEXT)')
    c.execute('CREATE TABLE IF NOT EXISTS custody (id INTEGER PRIMARY KEY, case_id TEXT, utc TEXT, actor TEXT, action TEXT, details TEXT)')
    c.commit()
    columns={r[1] for r in c.execute('PRAGMA table_info(custody)')}
    if 'record_hash' not in columns:
        c.execute('BEGIN IMMEDIATE')
        c.execute('ALTER TABLE custody ADD COLUMN previous_hash TEXT')
        c.execute('ALTER TABLE custody ADD COLUMN record_hash TEXT')
        for (case_id,) in c.execute('SELECT DISTINCT case_id FROM custody').fetchall():
            previous='0'*64
            for row in c.execute('SELECT id,utc,actor,action,details FROM custody WHERE case_id=? ORDER BY id',(case_id,)).fetchall():
                h=custody_hash(case_id,row,previous)
                c.execute('UPDATE custody SET previous_hash=?,record_hash=? WHERE id=?',(previous,h,row[0]))
                previous=h
            utc=datetime.now(timezone.utc).isoformat(); actor='System migration'; action='LEGACY CHAIN INITIALIZED'; details='Existing records sealed at migration; earlier integrity not established.'
            cur=c.execute('INSERT INTO custody(case_id,utc,actor,action,details) VALUES(?,?,?,?,?)',(case_id,utc,actor,action,details))
            h=custody_hash(case_id,(cur.lastrowid,utc,actor,action,details),previous)
            c.execute('UPDATE custody SET previous_hash=?,record_hash=? WHERE id=?',(previous,h,cur.lastrowid))
        c.commit()
    return c

def custody_hash(case_id, row, previous):
    payload = [case_id, *row, previous]
    return hashlib.sha256(json.dumps(payload, ensure_ascii=False, separators=(',', ':')).encode('utf-8')).hexdigest()

def chain_check(c, case_id):
    rows = c.execute('SELECT id,utc,actor,action,details,previous_hash,record_hash FROM custody WHERE case_id=? ORDER BY id',(case_id,)).fetchall()
    previous = '0'*64
    for row in rows:
        if row[5] != previous or row[6] != custody_hash(case_id,row[:5],previous):
            return False, len(rows), previous, 'Invalid record '+str(row[0])
        previous = row[6]
    return True,len(rows),previous,'Linked records consistent' if rows else 'Empty chain'

def audit(action, details):
    if active_case:
        case_id=active_case[0]
        with db() as c:
            c.execute('BEGIN IMMEDIATE')
            ok, count, previous, message=chain_check(c,case_id)
            if not ok: raise RuntimeError('Custody chain invalid: '+message)
            utc=datetime.now(timezone.utc).isoformat(); actor=active_case[2]
            cur=c.execute('INSERT INTO custody(case_id,utc,actor,action,details) VALUES(?,?,?,?,?)',(case_id,utc,actor,action,details))
            h=custody_hash(case_id,(cur.lastrowid,utc,actor,action,details),previous)
            c.execute('UPDATE custody SET previous_hash=?,record_hash=? WHERE id=?',(previous,h,cur.lastrowid))

def archive_inventory(evidence, reports, actor):
    """Archive the entire active evidence directory and its baseline records."""
    archive = evidence.parent / 'ArchivedEvidence' / ('clear_' + uuid.uuid4().hex)
    archive.mkdir(parents=True)
    record = {'utc': datetime.now(timezone.utc).isoformat(), 'actor': actor,
              'action': 'CLEAR INVENTORY', 'archive': str(archive),
              'files': [str(p.relative_to(evidence)) for p in evidence.rglob('*') if p.is_file()]}
    moved = []
    try:
        (archive / 'clear_record.json').write_text(json.dumps(record, indent=2), encoding='utf-8')
        for source in (evidence, reports / 'original_hashes.json', reports / 'synthetic_reference.json'):
            if source.exists():
                target = archive / source.name
                source.rename(target)
                moved.append((source, target))
        evidence.mkdir()
    except Exception:
        if evidence.exists() and any(src == evidence for src, _ in moved):
            evidence.rmdir()
        for source, target in reversed(moved):
            target.rename(source)
        raise
    return record



def export_pdf(path, case, rows, custody, baseline_data, synthetic, port):
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from xml.sax.saxutils import escape
    styles=getSampleStyleSheet()
    green=colors.HexColor('#08783f')
    styles['Heading2'].textColor=green
    styles.add(ParagraphStyle(name='Hash',fontName='Courier',fontSize=8,leading=11,wordWrap='CJK'))
    def p(value,style='BodyText'): return Paragraph(escape(str(value)).replace('\n','<br/>'),styles[style])
    counts={k:sum(r[3]==k for r in rows) for k in ('PASS','FAIL','MISSING','NEW','ERROR','MISMATCH','PENDING','UNBASELINED')}
    story=[p('FORENSIC SHIELD','Heading2'),p('Evidence integrity report','Title'),p('Generated UTC: '+datetime.now(timezone.utc).isoformat()),Spacer(1,12)]
    for label,value in zip(('Case ID','Investigation','Investigator','Case created UTC'),case): story.append(p(label+': '+str(value)))
    story.extend([p('Acquisition: '+('Synthetic dataset reference present; no physical mobile acquisition claimed.' if synthetic else 'Source not established by synthetic reference. See custody records.')),p('Baseline created UTC: '+str(baseline_data.get('created_utc','Unknown'))),p('Verification UTC: '+', '.join(sorted({r[4] for r in rows if r[4]}))),p('Hardware engine: ESP32-S3; USB serial, 921600 baud. Current configured port: '+port),p('Verification summary','Heading2')])
    t=Table([[p('Total'),p('Verified'),p('Modified'),p('Other flags')],[p(len(rows)),p(counts['PASS']),p(counts['FAIL']),p(len(rows)-counts['PASS']-counts['FAIL'])]],colWidths=[123]*4)
    t.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),colors.HexColor('#e5f2e9')),('BOX',(0,0),(-1,-1),0.5,green),('VALIGN',(0,0),(-1,-1),'TOP'),('BOTTOMPADDING',(0,0),(-1,-1),8)])); story.append(t)
    story.append(p('All listed evidence matched the baseline in both engines at the recorded verification time.' if counts['PASS']==len(rows) else 'One or more files did not pass verification. Review individual results; non-PASS does not necessarily establish deliberate tampering.'))
    story.append(p('Evidence verification details','Heading2'))
    for n,b,c,status,stamp,h in rows:
        story.append(KeepTogether([p(n+' | '+status,'Heading3'),p('Baseline: '+(b or 'Not available'),'Hash'),p('Python:   '+(c or 'Not available'),'Hash'),p('ESP32:    '+(h or 'Not available'),'Hash'),p('Verified UTC: '+(stamp or 'Not available')),Spacer(1,6)]))
    story.append(p('Chain of custody records','Heading2'))
    if not custody: story.append(p('No custody records available.'))
    for utc,actor,action,details in custody:
        story.extend([p(utc+' | '+actor+' | '+action,'Heading3'),p(details)])
    story.extend([p('Scope and limitations','Heading2'),p('This report records the completed verification session, not a guarantee of current file integrity or source authenticity. Custody records are hash-linked in V8.2; local consistency alone cannot establish authenticity. Compare a separately protected checkpoint. Synthetic evidence is for academic demonstration.')])
    def footer(c,d):
        c.setStrokeColor(green); c.line(48,42,A4[0]-48,42); c.setFont('Helvetica',8); c.drawString(48,30,'Forensic Shield | Investigation record'); c.drawRightString(A4[0]-48,30,str(d.page))
    SimpleDocTemplate(str(path),pagesize=A4,leftMargin=48,rightMargin=48,topMargin=42,bottomMargin=56,title='Forensic Shield Evidence Integrity Report').build(story,onFirstPage=footer,onLaterPages=footer)


def timeline_events(paths):
    """Read supported mobile artifacts without changing evidence; normalize to UTC."""
    events, warnings = [], []
    kinds = {'sms_messages.csv':'SMS', 'call_logs.csv':'Call', 'browser_history.csv':'Browser', 'location_history.csv':'Location'}
    def add(raw, kind, source, detail, line):
        try:
            stamp = datetime.fromisoformat(raw.replace('Z', '+00:00'))
            if stamp.utcoffset() is None: raise ValueError('Missing timezone')
            events.append((stamp.astimezone(timezone.utc).isoformat(timespec='microseconds'), kind, source, str(line), raw, detail))
        except (ValueError, TypeError, AttributeError):
            warnings.append(f'{source}:{line}: invalid or timezone-free timestamp')
    for name, path in paths.items():
        base = path.name.lower()
        if base not in kinds and base != 'whatsapp_chat.txt': continue
        try:
            if path.stat().st_size > 10*1024*1024: raise ValueError('Artifact exceeds 10 MiB timeline limit')
            with path.open(encoding='utf-8-sig', newline='') as f:
                if base in kinds:
                    reader = csv.DictReader(f)
                    if 'timestamp' not in (reader.fieldnames or []): raise ValueError('Missing timestamp column')
                    for row in reader:
                        add(row.get('timestamp'), kinds[base], name, ' | '.join(f'{k}: {v}' for k,v in row.items() if k != 'timestamp'), reader.line_num)
                else:
                    for i, line in enumerate(f, 1):
                        line=line.strip()
                        if not line or line.startswith('SYNTHETIC CHAT'): continue
                        parts=line.split(maxsplit=1)
                        if len(parts)==2: add(parts[0], 'WhatsApp', name, parts[1], i)
                        else: warnings.append(f'{name}:{i}: unparsed chat line')
        except Exception as e: warnings.append(f'{name}: {e}')
    return sorted(events), warnings


from PySide6.QtWidgets import *
from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QPainter, QColor, QPen, QFont, QIcon

class Ring(QWidget):
    def __init__(self):
        super().__init__(); self.value=0; self.setMinimumSize(170,170)
    def paintEvent(self,event):
        p=QPainter(self); p.setRenderHint(QPainter.RenderHint.Antialiasing); s=min(self.width(),self.height())-30
        from PySide6.QtCore import QRectF
        r=QRectF((self.width()-s)/2,(self.height()-s)/2,s,s)
        p.setPen(QPen(QColor('#e1eee6'),12)); p.drawEllipse(r)
        p.setPen(QPen(QColor('#16834b'),12,Qt.PenStyle.SolidLine,Qt.PenCapStyle.RoundCap)); p.drawArc(r,90*16,-int(360*16*self.value/100))
        p.setPen(QColor('#173b29')); p.setFont(QFont('Segoe UI',28,QFont.Weight.Bold)); p.drawText(r,Qt.AlignmentFlag.AlignCenter,f'{self.value}%')

class Window(QMainWindow):
    def __init__(self):
        super().__init__(); self.setWindowTitle('Forensic Shield / Verdant Edition 08.5.1'); self.resize(1450,900); self.setMinimumSize(1050,720)
        self.rows=[]; self.busy=False; self.events=queue.Queue(); self.controls=[]
        base=QWidget(); self.setCentralWidget(base); outer=QHBoxLayout(base); outer.setContentsMargins(0,0,0,0); outer.setSpacing(0)
        side=QFrame(); side.setObjectName('sidebar'); side.setFixedWidth(250); outer.addWidget(side); side_layout=QVBoxLayout(side); side_layout.setContentsMargins(0,0,0,0); scroll=QScrollArea(); scroll.setWidgetResizable(True); scroll.setFrameShape(QFrame.Shape.NoFrame); scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff); side_layout.addWidget(scroll); content=QWidget(); content.setObjectName('navContent'); scroll.setWidget(content); nav=QVBoxLayout(content); nav.setSizeConstraint(QLayout.SizeConstraint.SetMinimumSize); nav.setContentsMargins(14,16,14,16); nav.setSpacing(7)
        nav.addWidget(self.label('◈  FORENSIC',23,'accent')); nav.addWidget(self.label('SHIELD / 08.5.1',19)); nav.addWidget(self.label('VERDANT EDITION',11,'muted')); nav.addSpacing(10)
        for title,fn in [('Overview',lambda:self.pages.setCurrentIndex(0)),('Mobile intelligence',self.analysis),('Activity timeline',self.timeline),('Evidence details',self.details),('Export PDF report',self.pdf_report),('Report archive',lambda:self.folder(REPORTS)),('Evidence vault',lambda:self.folder(EVIDENCE)),('Custody records',self.custody)]: 
            button=self.btn(title,fn); button.setMinimumHeight(40); nav.addWidget(button)
        nav.addStretch(); nav.addWidget(self.label('HARDWARE ENGINE',11,'muted')); nav.addWidget(self.label('ESP32-S3',22)); self.port=QLineEdit('COM12'); nav.addWidget(self.port); nav.addWidget(self.label('USB SERIAL / 921600',11,'muted')); self.conn=self.label('NOT TESTED',13,'accent'); nav.addWidget(self.conn); test_button=self.btn('Test connection',lambda:self.run(lambda p:(None,hardware(p,'STATUS')))); test_button.setMinimumHeight(40); nav.addWidget(test_button)
        self.pages=QStackedWidget(); outer.addWidget(self.pages,1); page=QWidget(); self.dashboard_scroll=QScrollArea(); self.dashboard_scroll.setWidgetResizable(True); self.dashboard_scroll.setFrameShape(QFrame.Shape.NoFrame); self.dashboard_scroll.setWidget(page); self.pages.addWidget(self.dashboard_scroll); main=QVBoxLayout(page); main.setSizeConstraint(QLayout.SizeConstraint.SetMinimumSize); main.setContentsMargins(28,22,28,20); main.setSpacing(14)
        main.addWidget(self.label('OPERATIONS  /  EVIDENCE INTEGRITY',12,'accent')); main.addWidget(self.label('Investigation overview',32)); self.case=self.label('Legacy workspace',14,'muted'); main.addWidget(self.case)
        actions=QHBoxLayout(); main.addLayout(actions)
        for title,fn in [('New case',self.new_case),('Open case',self.open_case),('Import files',self.import_files),('Evidence acquisition',self.acquire)]: actions.addWidget(self.btn(title,fn))
        actions.addStretch()
        hero=QHBoxLayout(); main.addLayout(hero); panel=QFrame(); panel.setObjectName('panel'); h=QHBoxLayout(panel); self.ring=Ring(); h.addWidget(self.ring); info=QVBoxLayout(); h.addLayout(info); info.addStretch(); info.addWidget(self.label('INTEGRITY SCORE',12,'muted')); self.summary=self.label('Awaiting verification',20); info.addWidget(self.summary); info.addWidget(self.label('Independent SHA-256 engines',12,'muted')); info.addStretch(); hero.addWidget(panel,2)
        stats=QGridLayout(); hero.addLayout(stats,2); self.metrics=[]
        for i,(name,color) in enumerate([('Evidence','#244d38'),('Verified','#16834b'),('Modified','#b42338'),('Other flags','#946200')]):
            card=QFrame(); card.setObjectName('panel'); l=QVBoxLayout(card); l.addWidget(self.label(name.upper(),11,'muted')); v=self.label('0',30); v.setStyleSheet('color:'+color); l.addWidget(v); self.metrics.append(v); stats.addWidget(card,i//2,i%2)
        bar=QHBoxLayout(); main.addLayout(bar); bar.addWidget(self.btn('Dual verify',lambda:self.run(verify,live=True),True)); bar.addWidget(self.btn('Generate baseline',lambda:self.run(lambda p:baseline()))); bar.addStretch(); self.progress=QProgressBar(); self.progress.setTextVisible(False); self.progress.setFixedWidth(150); bar.addWidget(self.progress)
        self.live_panel=QFrame(); self.live_panel.setObjectName('panel'); live=QVBoxLayout(self.live_panel)
        self.live_title=self.label('Live verification',14,'accent'); live.addWidget(self.live_title)
        self.live_stats=self.label('',11,'muted'); live.addWidget(self.live_stats)
        self.live_file=QProgressBar(); self.live_file.setRange(0,100); self.live_file.setTextVisible(True); live.addWidget(self.live_file)
        dismiss=QPushButton("Hide verification details"); dismiss.clicked.connect(self.live_panel.hide); live.addWidget(dismiss); self.live_panel.hide(); main.addWidget(self.live_panel)
        tools=QHBoxLayout(); main.addLayout(tools); tools.addWidget(self.label('Evidence inventory',21)); tools.addStretch(); self.search=QLineEdit(); self.search.setPlaceholderText('Search evidence'); tools.addWidget(self.search); self.filter=QComboBox(); self.filter.addItems(['ALL','PASS','FAIL','NEW','MISSING','ERROR','MISMATCH','PENDING','UNBASELINED']); tools.addWidget(self.filter); tools.addWidget(self.btn('Archive selected',self.remove)); tools.addWidget(self.btn('Clear inventory',self.clear))
        self.table=QTableWidget(0,5); self.table.setMinimumHeight(320); self.table.setHorizontalHeaderLabels(['Evidence file','Baseline SHA-256','Python SHA-256','ESP32 SHA-256','Result']); self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch); self.table.verticalHeader().hide(); self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows); self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection); self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers); self.table.setAlternatingRowColors(True); self.table.doubleClicked.connect(self.details); main.addWidget(self.table,1)
        self.status=self.label('Ready',12,'muted'); self.status.setWordWrap(True); main.addWidget(self.status); self.search.textChanged.connect(self.refresh); self.filter.currentTextChanged.connect(self.refresh)
        self.timer=QTimer(self); self.timer.timeout.connect(self.poll); self.timer.start(30); self.reload()
    def label(self,text,size=14,role=''):
        w=QLabel(text); w.setFont(QFont('Segoe UI',size)); w.setProperty('role',role); w.setStyleSheet('background: transparent;'); return w
    def btn(self,text,fn,primary=False):
        b=QPushButton(text); b.setProperty('primary',primary); b.setCursor(Qt.CursorShape.PointingHandCursor); b.setProperty('danger',text in ('Archive selected','Clear inventory')); b.clicked.connect(lambda checked=False:fn()); self.controls.append(b); return b
    def error(self,e): QMessageBox.warning(self,'Forensic Shield',str(e))
    def folder(self,p):
        try: os.startfile(p)
        except Exception as e:self.error(e)
    def reload(self): self.rows=inventory(); self.refresh()
    def refresh(self,*args):
        n=len(self.rows); passed=sum(r[3]=='PASS' for r in self.rows); fail=sum(r[3]=='FAIL' for r in self.rows)
        for w,v in zip(self.metrics,[n,passed,fail,n-passed-fail]):w.setText(str(v))
        self.ring.value=round(100*passed/max(n,1)); self.ring.update(); self.summary.setText(f'{passed} / {n} files verified' if n else 'Awaiting evidence')
        self.table.setRowCount(0)
        for r in self.rows:
            if self.search.text().lower() not in r[0].lower() or self.filter.currentText() not in ('ALL',r[3]):continue
            i=self.table.rowCount(); self.table.insertRow(i); self.table.setRowHeight(i,40)
            for j,v in enumerate([r[0],r[1],r[2],r[5],r[3]]):
                item=QTableWidgetItem(v[:18]+'…' if j in (1,2,3) and v else v or '—'); item.setToolTip(v); item.setData(Qt.ItemDataRole.UserRole,r[0]); self.table.setItem(i,j,item)
                if j==4:item.setForeground(QColor({'PASS':'#16834b','FAIL':'#b42338'}.get(v,'#946200')))
    def run(self,fn,live=False):
        if self.busy:return
        self.busy=True; port=self.port.text().strip(); self.status.setText('Operation in progress…'); self.progress.setRange(0,0)
        self.live_panel.setVisible(live)
        if live:
            self.live_title.setText('Connecting to ESP32-S3…'); self.live_stats.setText('Waiting for hardware'); self.live_file.setValue(0)
        self.port.setEnabled(False)
        for b in self.controls:b.setEnabled(False)
        def worker():
            try:self.events.put((fn(port,lambda data:self.events.put((data,"PROGRESS"))) if live else fn(port),None))
            except Exception as e:self.events.put((None,str(e)))
        threading.Thread(target=worker,daemon=True).start()
    def poll(self):
        try:result,error=self.events.get_nowait()
        except queue.Empty:return
        if error=='PROGRESS':
            d=result
            self.progress.setRange(0,100); self.progress.setValue(min(100,int(100*d['sent']/max(1,d['total']))))
            self.live_file.setValue(min(100,int(100*d['file_sent']/max(1,d['size']))) if d['size'] else (100 if d['phase']=='PASS' else 0))
            eta=(d['total']-d['sent'])/d['rate'] if d['rate']>0 and d['phase'] not in ('ERROR','MISSING') else None
            self.live_title.setText(f"File {d['index']+1}/{d['count']} — {d['name']} | {d['phase']}")
            self.live_stats.setText(f"{d['sent']:,} / {d['total']:,} bytes  |  {d['rate']/1024:.1f} KiB/s  |  Elapsed {d['elapsed']:.1f}s  |  Transfer ETA "+(f'{eta:.1f}s' if eta is not None else '—'))
            return
        self.busy=False; self.progress.setRange(0,100); self.port.setEnabled(True)
        if self.live_panel.isVisible():
            self.live_title.setText('Verification interrupted' if error else 'Verification finished — review results')
        else: self.progress.setValue(0)
        for b in self.controls:b.setEnabled(True)
        if error:self.status.setText(error); self.error(error); return
        data,msg=result; self.status.setText(msg)
        try:audit('OPERATION RESULT',msg)
        except Exception as e:self.error('Operation completed but custody logging failed: '+str(e))
        if msg.startswith('ESP32 STATUS'):self.conn.setText('RESPONDED')
        elif msg.startswith('Hardware unavailable'):self.conn.setText('UNAVAILABLE')
        if data is not None:self.rows=data; self.refresh()
    def select(self,r):
        global active_case,EVIDENCE,REPORTS,MANIFEST
        active_case=r; EVIDENCE=CASES/r[0]/'Evidence'; REPORTS=CASES/r[0]/'Reports'; MANIFEST=REPORTS/'original_hashes.json'; EVIDENCE.mkdir(parents=True,exist_ok=True); REPORTS.mkdir(exist_ok=True); self.case.setText(r[0]+'  /  '+r[1]); self.reload()
        try:audit('OPEN CASE',r[1])
        except Exception as e:self.error(e)
    def new_case(self):
        title,ok=QInputDialog.getText(self,'New case','Title');
        if not ok or not title.strip():return
        actor,ok=QInputDialog.getText(self,'New case','Investigator');
        if not ok or not actor.strip():return
        r=('FS-'+datetime.now().strftime('%Y')+'-'+uuid.uuid4().hex[:10].upper(),title,actor,datetime.now(timezone.utc).isoformat())
        with db() as c:c.execute('INSERT INTO cases VALUES(?,?,?,?)',r)
        self.select(r); audit('CREATE CASE',title)
    def open_case(self):
        with db() as c:rs=c.execute('SELECT * FROM cases ORDER BY created DESC').fetchall()
        if not rs:return self.error('No cases yet')
        labels=[r[0]+' | '+r[1] for r in rs]; val,ok=QInputDialog.getItem(self,'Open case','Investigation',labels,0,False)
        if ok:self.select(rs[labels.index(val)])
    def import_files(self):
        if not active_case or MANIFEST.exists():return self.error('Open an unsealed case first.')
        names,_=QFileDialog.getOpenFileNames(self,'Import evidence')
        for name in names:
            try:
                src=Path(name); data=src.read_bytes(); dest=EVIDENCE/src.name
                with dest.open('xb') as f:f.write(data)
                audit('IMPORT COPY',json.dumps({'file':dest.name,'sha256':hashlib.sha256(data).hexdigest()}))
            except Exception as e:self.error(e)
        self.reload()
    def acquire(self):
        if not active_case or MANIFEST.exists() or files():return self.error('Open an empty case first.')
        folder=QFileDialog.getExistingDirectory(self,'Select synthetic dataset',str(BASE))
        if not folder:return
        try:
            source=Path(folder); m=json.loads((source/'sha256_manifest.json').read_text()); staged={}
            if m.get('synthetic') is not True or m.get('algorithm')!='SHA-256':raise ValueError('Invalid synthetic manifest')
            for name,h in m['files'].items():
                if Path(name).name!=name or '/' in name or '\\' in name:raise ValueError('Invalid filename')
                p=source/'Evidence'/name
                if p.is_symlink() or p.stat().st_size>10*1024*1024:raise ValueError('Unsupported file')
                data=p.read_bytes()
                if hashlib.sha256(data).hexdigest()!=h:raise ValueError('Hash mismatch: '+name)
                staged[name]=data
            for name,data in staged.items():
                with (EVIDENCE/name).open('xb') as f:f.write(data)
                audit('SYNTHETIC ACQUISITION',name+' '+m['files'][name])
            with (REPORTS/'synthetic_reference.json').open('x') as f:json.dump(m,f,indent=2)
            self.status.setText('Synthetic reference validated. Generate baseline next.')
        except Exception as e:self.error(e)
        self.reload()
    def selected(self):
        i=self.table.currentRow(); return self.table.item(i,0).data(Qt.ItemDataRole.UserRole) if i>=0 else None
    def remove(self):
        name=self.selected(); p=files().get(name)
        if not p:return self.error('Select an available file')
        if QMessageBox.question(self,'Archive evidence','Archive '+name+'? Baseline remains.')!=QMessageBox.StandardButton.Yes:return
        try:
            a=EVIDENCE.parent/'ArchivedEvidence'/uuid.uuid4().hex; a.mkdir(parents=True); (a/'metadata.json').write_text(json.dumps({'file':name,'sha256':digest(p)})); dest=a/'data'; dest.mkdir(); p.rename(dest/p.name); audit('ARCHIVE EVIDENCE',name)
        except Exception as e:self.error(e)
        self.reload()
    def clear(self):
        if QMessageBox.question(self,'Clear inventory','Archive all evidence and active baseline? Reports remain.')!=QMessageBox.StandardButton.Yes:return
        try:audit('CLEAR INVENTORY',json.dumps(archive_inventory(EVIDENCE,REPORTS,active_case[2] if active_case else 'Legacy')))
        except Exception as e:self.error(e)
        self.reload()
    def show_text(self,title,text):
        d=QDialog(self); d.setWindowTitle(title); d.resize(900,600); l=QVBoxLayout(d); t=QPlainTextEdit(text); t.setReadOnly(True); l.addWidget(t); d.exec()
    def details(self,*args):
        r=next((r for r in self.rows if r[0]==self.selected()),None)
        if r:self.show_text(r[0],f'Baseline: {r[1]}\n\nPython: {r[2]}\n\nESP32: {r[5]}\n\nResult: {r[3]}\nUTC: {r[4]}')
    def custody(self):
        if not active_case:return self.error('Open a case first')
        case_id=active_case[0]
        d=QDialog(self); d.setWindowTitle('Secure custody / SHA-256'); d.resize(1000,650)
        l=QVBoxLayout(d); status=QLabel(); l.addWidget(status); t=QPlainTextEdit(); t.setReadOnly(True); l.addWidget(t)
        def refresh():
            with db() as c:
                ok,n,head,msg=chain_check(c,case_id)
                rs=c.execute('SELECT id,utc,actor,action,details,previous_hash,record_hash FROM custody WHERE case_id=? ORDER BY id',(case_id,)).fetchall()
            status.setText(('CONSISTENT' if ok else 'INTEGRITY FAILURE')+' | '+str(n)+' records | '+msg)
            status.setStyleSheet('color:'+('#08783f' if ok else '#b42338'))
            t.setPlainText('Chain head: '+head+'\nLocal consistency only; compare a separately protected checkpoint.\n\n'+'\n\n'.join(' | '.join(map(str,r[:5]))+'\nPrevious: '+str(r[5])+'\nRecord: '+str(r[6]) for r in rs))
            return ok,n,head
        def export_checkpoint():
            ok,n,head=refresh()
            if not ok or not n:return self.error('No valid nonempty chain')
            path,_=QFileDialog.getSaveFileName(d,'Save checkpoint to separate trusted storage','custody_checkpoint.json','JSON (*.json)')
            if path:
                try:
                    with open(path,'x',encoding='utf-8') as f:json.dump({'case_id':case_id,'count':n,'head':head},f,indent=2)
                except Exception as e:self.error(e)
        def compare():
            path,_=QFileDialog.getOpenFileName(d,'Open trusted checkpoint','','JSON (*.json)')
            if not path:return
            try:
                cp=json.loads(Path(path).read_text(encoding='utf-8')); ok,n,head=refresh()
                with db() as c: hashes=c.execute('SELECT record_hash FROM custody WHERE case_id=? ORDER BY id',(case_id,)).fetchall()
                k=cp['count']; match=ok and cp['case_id']==case_id and type(k) is int and 0<k<=len(hashes) and hashes[k-1][0]==cp['head']
                QMessageBox.information(d,'Checkpoint comparison','Trusted prefix matches' if match else 'CHECKPOINT MISMATCH')
            except Exception as e:self.error(e)
        for label,fn in [('Verify custody chain',refresh),('Export checkpoint',export_checkpoint),('Compare checkpoint',compare)]:
            button=QPushButton(label); button.clicked.connect(fn); l.addWidget(button)
        refresh(); d.exec()
    def pdf_report(self):
        if not active_case:return self.error('Open a case first.')
        if not self.rows or not all(r[4] for r in self.rows):return self.error('Run Dual verify before exporting a report.')
        try:
            with db() as c: records=c.execute('SELECT utc,actor,action,details FROM custody WHERE case_id=? ORDER BY id',(active_case[0],)).fetchall()
            with db() as c: ok,n,head,msg=chain_check(c,active_case[0])
            records.append((datetime.now(timezone.utc).isoformat(),'System','CUSTODY CHAIN CHECK',str(ok)+' | '+msg+' | Head: '+head))
            path=REPORTS / ('forensic_report_'+datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S_%f')+'.pdf')
            export_pdf(path,active_case,list(self.rows),records,json.loads(MANIFEST.read_text(encoding='utf-8')),(REPORTS/'synthetic_reference.json').exists(),self.port.text().strip())
            audit('EXPORT PDF',path.name)
            self.status.setText('PDF report saved: '+path.name)
            if QMessageBox.question(self,'Report exported','Open the PDF report now?')==QMessageBox.StandardButton.Yes:os.startfile(path)
        except ImportError:self.error('Install ReportLab: python -m pip install reportlab')
        except Exception as e:self.error(e)
    def timeline(self):
        events, warnings = timeline_events(files())
        d=QDialog(self); d.setWindowTitle('Mobile activity timeline / UTC'); d.resize(1200,700)
        layout=QVBoxLayout(d); layout.addWidget(self.label('Mobile activity timeline',25,'accent'))
        layout.addWidget(self.label('Read-only artifact timestamps • UTC • Equal timestamps do not establish event order',11,'muted'))
        tools=QHBoxLayout(); layout.addLayout(tools)
        search=QLineEdit(); search.setPlaceholderText('Search activity, contact or source'); tools.addWidget(search,2)
        kind=QComboBox(); kind.addItems(['All types']+sorted({r[1] for r in events})); tools.addWidget(kind)
        summary=QLabel(); layout.addWidget(summary)
        table=QTableWidget(0,6); table.setHorizontalHeaderLabels(['Time (UTC)','Activity','Source','Line','Original timestamp','Details']); table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers); table.setAlternatingRowColors(True); table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents); table.horizontalHeader().setStretchLastSection(True); layout.addWidget(table,1)
        def selected_rows():
            return [r for r in events if (kind.currentText()=='All types' or r[1]==kind.currentText()) and search.text().casefold() in ' '.join(r).casefold()]
        def refresh(*args):
            rows=selected_rows(); table.setRowCount(len(rows))
            for i,r in enumerate(rows):
                for j,v in enumerate(r):
                    item=QTableWidgetItem(v); item.setToolTip(v); table.setItem(i,j,item)
            summary.setText(f'{len(rows)} of {len(events)} events • {len(warnings)} parsing warnings • Content not independently authenticated')
        def export():
            path,_=QFileDialog.getSaveFileName(d,'Export filtered timeline',str(REPORTS/('timeline_'+datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S_%f')+'.csv')),'CSV (*.csv)')
            if not path:return
            try:
                def safe(v): return "'"+v if v.lstrip().startswith(('=','+','-','@')) else v
                with open(path,'x',encoding='utf-8-sig',newline='') as f:
                    w=csv.writer(f); w.writerow(['utc','activity','source','line','original_timestamp','details']); w.writerows([safe(v) for v in r] for r in selected_rows())
                audit('EXPORT TIMELINE',str(path)); QMessageBox.information(d,'Timeline','CSV saved')
            except Exception as e:self.error(e)
        b=QPushButton('Export filtered CSV'); b.clicked.connect(export); tools.addWidget(b)
        b=QPushButton('Parsing warnings'); b.clicked.connect(lambda:self.show_text('Timeline parsing warnings','\n'.join(warnings) or 'No parsing warnings')); tools.addWidget(b)
        search.textChanged.connect(refresh); kind.currentTextChanged.connect(refresh); refresh(); d.exec()

    def analysis(self):
        paths=files()
        if not paths:return self.error('No evidence')
        d=QDialog(self); d.setWindowTitle('Mobile intelligence / Read only'); d.resize(1050,650); l=QHBoxLayout(d); ls=QListWidget(); ls.addItems(list(paths)); l.addWidget(ls,1); t=QPlainTextEdit(); t.setReadOnly(True); l.addWidget(t,3)
        def preview(name):
            p=paths.get(name)
            if not p:return
            try:
                info=f'{name}\nSHA-256: {digest(p)}\n\n'
                if p.suffix.lower() in ('.txt','.csv','.json','.vcf'):
                    with p.open(encoding='utf-8-sig',errors='replace') as f:info+=f.read(200000)
                elif p.suffix.lower()=='.db':
                    with sqlite3.connect(p.resolve().as_uri()+'?mode=ro&immutable=1',uri=True) as c:
                        for (table,) in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall():info+=table+'\n'+str(c.execute('SELECT * FROM "'+table.replace('"','""')+'" LIMIT 100').fetchall())+'\n'
                else:info+='Binary evidence — inspect a working copy.'
                t.setPlainText(info)
            except Exception as e:t.setPlainText(str(e))
        ls.currentTextChanged.connect(preview); ls.setCurrentRow(0); d.exec()
    def closeEvent(self,event):
        if self.busy:event.ignore(); self.error('Wait for the active operation to finish.')
        else:event.accept()

if __name__=='__main__':
    app=QApplication([]); app.setWindowIcon(QIcon(str(ASSETS/'forensic_shield.ico'))); app.setFont(QFont('Segoe UI',11)); app.setStyle('Fusion'); app.setStyleSheet('''
    QWidget {background:#ffffff;color:#18382a;}
    QFrame#sidebar {background:#f0f7f2;border-right:1px solid #d7e6dc;}
    QFrame#panel {background:#ffffff;border:1px solid #d6e7dc;border-radius:18px;}
    QLabel {background:transparent;} QLabel[role="accent"] {color:#08783f;} QLabel[role="muted"] {color:#536b5c;}
    QPushButton {background:#ffffff;border:1px solid #c9ded0;border-radius:9px;padding:10px 13px;font-weight:600;color:#24513a;}
    QWidget#navContent, QFrame#sidebar QScrollArea {background:#f0f7f2;}
    QFrame#sidebar QPushButton {text-align:left;background:#e6f2e9;border:1px solid transparent;padding:6px 10px;}
    QPushButton:hover,QFrame#sidebar QPushButton:hover {background:#d8efdf;border-color:#16834b;}
    QPushButton[primary="true"] {background:#08783f;color:#ffffff;border:1px solid #08783f;}
    QPushButton[primary="true"]:hover {background:#065f32;}
    QPushButton[danger="true"] {color:#a62435;border-color:#efd4d8;} QPushButton[danger="true"]:hover {background:#fff0f1;border-color:#c95a68;}
    QPushButton:disabled {color:#87988d;background:#edf2ee;border-color:#e0e8e2;}
    QLineEdit,QComboBox,QPlainTextEdit,QListWidget {background:#ffffff;border:1px solid #c9ded0;border-radius:8px;padding:8px;selection-background-color:#ccebd6;selection-color:#173b29;}
    QLineEdit:focus,QComboBox:focus {border:1px solid #16834b;}
    QTableWidget {background:#ffffff;alternate-background-color:#f3f8f4;border:1px solid #d6e7dc;border-radius:10px;gridline-color:#e6eee8;selection-background-color:#d5eddd;selection-color:#173b29;}
    QHeaderView::section {background:#e5f2e9;color:#28553b;padding:10px;border:0;font-weight:600;}
    QProgressBar {background:#e1eee6;border:0;border-radius:5px;height:8px;} QProgressBar::chunk {background:#16834b;border-radius:5px;}
    QScrollBar:vertical {background:#f0f7f2;width:10px;} QScrollBar::handle:vertical {background:#a5c8b0;border-radius:5px;min-height:25px;}
    QScrollBar::add-line:vertical,QScrollBar::sub-line:vertical {height:0px;}

    '''); w=Window(); w.show(); app.exec()
