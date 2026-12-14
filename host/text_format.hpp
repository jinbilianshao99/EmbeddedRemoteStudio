#pragma once

#include <QtCore>
#include <algorithm>

// QPlainTextEdit normalizes paragraph delimiters. Keep them separately so a
// character edit does not rewrite unrelated bytes in a mixed-EOL file.
struct RemoteTextFormat {
    QString normalized;
    QByteArray endings; // L=LF, C=CR, W=CRLF
    bool bom=false;
    char preferred='L';

    explicit RemoteTextFormat(const QString& input={}) {
        bom=input.startsWith(QChar(0xfeff));
        normalized.reserve(input.size());
        for(qsizetype i=bom?1:0; i<input.size(); ++i) {
            const auto ch=input.at(i);
            if(ch=='\r') {
                const bool pair=i+1<input.size() && input.at(i+1)=='\n';
                endings+=pair?'W':'C';
                if(pair) ++i;
                normalized+='\n';
            } else {
                if(ch=='\n') endings+='L';
                normalized+=ch;
            }
        }
        if(!endings.isEmpty()) preferred=endings.front();
        for(const char kind:{'L','C','W'})
            if(endings.count(kind)>endings.count(preferred)) preferred=kind;
    }
    QString description() const {
        const auto encoding=bom?QString("UTF-8 BOM"):std::all_of(normalized.cbegin(),normalized.cend(),[](QChar c){return c.unicode()<128;})?
            QString("ASCII"):QString("UTF-8");
        const auto eol=endings.isEmpty()?"无换行":endings.count(preferred)!=endings.size()?"混合换行":
            preferred=='W'?"CRLF":preferred=='C'?"CR":"LF";
        return encoding+" · "+eol;
    }

    QString serialize(const QString& current) const {
        // Preserve leading and trailing unchanged runs. Retain the delimiters
        // of replaced lines by position; new lines use the prevailing style.
        const auto bound=qMin(current.size(),normalized.size());
        qsizetype first=0,last=0,leading=0,trailing=0;
        while(first<bound && current[first]==normalized[first]) {
            if(current[first]=='\n') ++leading;
            ++first;
        }
        while(last<bound-first && current[current.size()-1-last]==normalized[normalized.size()-1-last]) {
            if(current[current.size()-1-last]=='\n') ++trailing;
            ++last;
        }
        const auto count=current.count('\n');
        QString result;
        result.reserve(current.size()+count+1);
        if(bom) result+=QChar(0xfeff);
        qsizetype line=0;
        for(auto ch:current) {
            if(ch!='\n') {result+=ch; continue;}
            const auto index=line>=count-trailing?endings.size()-(count-line):line;
            const auto kind=(line<leading || line>=count-trailing || index<endings.size()-trailing)?
                endings.at(index):preferred;
            if(kind!='L') result+='\r';
            if(kind!='C') result+='\n';
            ++line;
        }
        return result;
    }
};
