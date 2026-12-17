import hashlib
import re
from pathlib import Path
import pymupdf

MAX_BYTES = 20 * 1024 * 1024
MAX_REVISIONS = 10
MAX_MARKERS = 200
MAX_TEXT_PAGES = 3
EOF_PATTERN = re.compile(rb'(?m)^startxref[ \t]*\r?\n[ \t]*(\d+)[ \t]*\r?\n%%EOF[ \t]*(?:\r\n|\n|\r|\Z)')


def unavailable(reason):
    return {'available': False, 'reason': reason}


def snapshot(doc, data, offset):
    metadata = doc.metadata or {}
    pages = []
    for i in range(min(doc.page_count, MAX_TEXT_PAGES)):
        text = doc[i].get_text()
        pages.append({'page': i+1, 'text_sha256': hashlib.sha256(text.encode('utf-8')).hexdigest(), 'text_preview': text[:500]})
    return {'revision': doc.version_count, 'startxref_offset': offset, 'recovered_prefix_bytes': len(data), 'prefix_sha256': hashlib.sha256(data).hexdigest(), 'page_count': doc.page_count, 'metadata': {k: metadata.get(k) or None for k in ('title','author','creator','producer','creationDate','modDate','subject','keywords')}, 'text_pages': pages, 'text_scan_complete': len(pages)==doc.page_count}


def analyze_pdf_history(file_path):
    try:
        with open(file_path,'rb') as f:
            data=f.read(MAX_BYTES+1)
        if len(data)>MAX_BYTES:
            return unavailable('PDF exceeds history analysis limit.')
        with pymupdf.open(stream=data,filetype='pdf') as doc:
            if not doc.is_pdf or doc.needs_pass or doc.is_encrypted or doc.is_repaired or doc.is_fast_webaccess or doc.xref_get_key(-1,'Encrypt')[0] != 'null':
                return unavailable('Unsupported encrypted, repaired or linearized PDF.')
            expected=doc.version_count
        if not 1 <= expected <= MAX_REVISIONS:
            return unavailable('Revision count exceeds supported range.')
        markers={}
        count=0
        last=None
        for m in EOF_PATTERN.finditer(data):
            count+=1
            if count>MAX_MARKERS: return unavailable('Too many candidate revision markers.')
            offset=int(m.group(1))
            if 0<=offset<m.start():
                markers.setdefault(offset,[]).append(m.end())
                last=m
        if last is None or data[last.end():].strip(b'\x00\t\n\x0c\r '):
            return unavailable('Final revision marker not recognized.')
        offset=int(last.group(1))
        end=len(data)
        revisions=[]
        for version in range(expected,0,-1):
            prefix=data[:end]
            with pymupdf.open(stream=prefix,filetype='pdf') as doc:
                if doc.is_repaired or doc.needs_pass or doc.is_encrypted or doc.is_fast_webaccess or doc.version_count!=version or doc.xref_get_key(-1,'Encrypt')[0] != 'null':
                    return unavailable('Historical prefix could not be validated.')
                revisions.append(snapshot(doc,prefix,offset))
                kind,value=doc.xref_get_key(-1,'Prev')
            if version==1:
                if kind!='null': return unavailable('Unexpected earlier cross-reference.')
                break
            if kind!='int': return unavailable('Missing earlier cross-reference.')
            prev=int(value)
            candidates=[n for n in markers.get(prev,[]) if prev<n<=offset]
            if prev>=offset or len(candidates)!=1:
                return unavailable('Earlier revision boundary missing or ambiguous.')
            end=candidates[0]
            offset=prev
        revisions.reverse()
        changes=[]
        for a,b in zip(revisions,revisions[1:]):
            ap={p['page']:p['text_sha256'] for p in a['text_pages']}
            bp={p['page']:p['text_sha256'] for p in b['text_pages']}
            changes.append({'from_revision':a['revision'],'to_revision':b['revision'],'metadata_changes':{k:{'before':v,'after':b['metadata'][k]} for k,v in a['metadata'].items() if v!=b['metadata'][k]},'page_count_changed':a['page_count']!=b['page_count'],'changed_text_pages':sorted(p for p in ap.keys() & bp.keys() if ap[p]!=bp[p])})
        return {'available':True,'versions_recovered':len(revisions),'revisions':revisions,'changes':changes,'limitations':['Only supported retained incremental revisions are inspected.','Extracted text covers at most three pages per revision; no OCR.','Prefix hashes may differ from separately saved files because revision boundary whitespace may differ.','Metadata is unverified and cannot establish devices or transfer history.']}
    except (RuntimeError,ValueError,OSError,OverflowError):
        return unavailable('PDF history parsing failed.')
