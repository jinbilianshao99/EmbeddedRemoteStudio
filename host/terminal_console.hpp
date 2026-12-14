#pragma once

#include <QtWidgets>
#include <vterm.h>
#include <algorithm>
#include <deque>
#include <functional>
#include <vector>

class TerminalConsole : public QWidget {
    struct VTermDeleter { void operator()(VTerm* term) const { if(term) vterm_free(term); } };
    std::unique_ptr<VTerm,VTermDeleter> terminal_{vterm_new(24,80)};
    VTermScreen* screen_=nullptr;
    std::deque<std::vector<VTermScreenCell>> history_;
    int rows_=24, columns_=80, scroll_=0;
    bool cursorVisible_=true;

    static int saveLine(int columns,const VTermScreenCell* cells,void* opaque) {
        auto& self=*static_cast<TerminalConsole*>(opaque);
        self.history_.emplace_back(cells,cells+columns);
        if(self.history_.size()>500) self.history_.pop_front();
        if(self.scroll_) self.scroll_=qMin(self.scroll_+1,int(self.history_.size()));
        return 1;
    }
    static int lineBack(int columns,VTermScreenCell* cells,void* opaque) {
        auto& self=*static_cast<TerminalConsole*>(opaque);
        if(self.history_.empty()) return 0;
        const auto& last=self.history_.back();
        const auto size=qMin(columns,int(last.size()));
        std::copy_n(last.begin(),size,cells);
        for(int i=size;i<columns;++i) {
            cells[i]={};
            cells[i].width=1;
            cells[i].fg.type=VTERM_COLOR_DEFAULT_FG;
            cells[i].bg.type=VTERM_COLOR_DEFAULT_BG;
        }
        self.history_.pop_back();
        self.scroll_=qMin(self.scroll_,int(self.history_.size()));
        return 1;
    }
    static int clearHistory(void* opaque) {
        auto& self=*static_cast<TerminalConsole*>(opaque);
        self.history_.clear();
        self.scroll_=0;
        return 1;
    }
    static int cursor(VTermPos,VTermPos,int visible,void* opaque) {
        static_cast<TerminalConsole*>(opaque)->cursorVisible_=visible;
        return 1;
    }

    VTermScreenCell cell(int row,int column) const {
        VTermScreenCell value{};
        const auto index=int(history_.size())-scroll_+row;
        if(index<int(history_.size())) {
            const auto& line=history_[index];
            if(column<int(line.size())) return line[column];
        } else {
            vterm_screen_get_cell(screen_,{index-int(history_.size()),column},&value);
        }
        return value;
    }

    QColor color(VTermColor color,bool foreground) const {
        if(VTERM_COLOR_IS_DEFAULT_FG(&color)) return palette().color(QPalette::Text);
        if(VTERM_COLOR_IS_DEFAULT_BG(&color)) return palette().color(QPalette::Base);
        vterm_screen_convert_color_to_rgb(screen_,&color);
        if(!VTERM_COLOR_IS_RGB(&color)) return palette().color(foreground?QPalette::Text:QPalette::Base);
        return QColor(color.rgb.red,color.rgb.green,color.rgb.blue);
    }

    static QString characters(const VTermScreenCell& cell) {
        QString text;
        for(auto scalar:cell.chars) {
            if(!scalar || scalar==0xffffffffu) break;
            char32_t character=scalar;
            text+=QString::fromUcs4(&character,1);
        }
        return text;
    }

    void copyScreen() {
        QString plain;
        for(int row=0;row<rows_;++row) {
            QString line;
            for(int column=0;column<columns_;++column) {
                const auto character=characters(cell(row,column));
                line+=character.isEmpty()?QStringLiteral(" "):character;
            }
            while(line.endsWith(' ')) line.chop(1);
            plain+=line+'\n';
        }
        QApplication::clipboard()->setText(plain);
    }

    static VTermKey special(int key) {
        switch(key) {
        case Qt::Key_Return: case Qt::Key_Enter:return VTERM_KEY_ENTER;
        case Qt::Key_Backspace:return VTERM_KEY_BACKSPACE;
        case Qt::Key_Tab: case Qt::Key_Backtab:return VTERM_KEY_TAB;
        case Qt::Key_Escape:return VTERM_KEY_ESCAPE;
        case Qt::Key_Up:return VTERM_KEY_UP;
        case Qt::Key_Down:return VTERM_KEY_DOWN;
        case Qt::Key_Left:return VTERM_KEY_LEFT;
        case Qt::Key_Right:return VTERM_KEY_RIGHT;
        case Qt::Key_Home:return VTERM_KEY_HOME;
        case Qt::Key_End:return VTERM_KEY_END;
        case Qt::Key_PageUp:return VTERM_KEY_PAGEUP;
        case Qt::Key_PageDown:return VTERM_KEY_PAGEDOWN;
        case Qt::Key_Delete:return VTERM_KEY_DEL;
        case Qt::Key_Insert:return VTERM_KEY_INS;
        default:
            return key>=Qt::Key_F1 && key<=Qt::Key_F12?VTermKey(VTERM_KEY_FUNCTION(key-Qt::Key_F1+1)):VTERM_KEY_NONE;
        }
    }
protected:
    void paintEvent(QPaintEvent*) override {
        QPainter painter(this);
        painter.fillRect(rect(),palette().base());
        const auto normal=font();
        const QFontMetrics metrics(normal);
        const auto cellWidth=qMax(1,metrics.horizontalAdvance('M'));
        const auto cellHeight=qMax(1,metrics.lineSpacing());
        for(int row=0;row<rows_ && row*cellHeight<height();++row) {
            for(int col=0;col<columns_ && col*cellWidth<width();++col) {
                const auto value=cell(row,col);
                if(value.chars[0]==0xffffffffu) continue;
                QRect region(col*cellWidth,row*cellHeight,qMax(1,int(value.width))*cellWidth,cellHeight);
                auto foreground=color(value.fg,true), background=color(value.bg,false);
                if(value.attrs.reverse) std::swap(foreground,background);
                if(background!=palette().color(QPalette::Base)) painter.fillRect(region,background);
                if(value.attrs.conceal || !value.chars[0]) continue;
                auto style=normal;
                style.setBold(value.attrs.bold);
                style.setItalic(value.attrs.italic);
                style.setUnderline(value.attrs.underline!=0);
                style.setStrikeOut(value.attrs.strike);
                painter.setFont(style);
                painter.setPen(foreground);
                painter.drawText(region.x(),region.y()+metrics.ascent(),characters(value));
            }
        }
        if(!scroll_ && cursorVisible_ && hasFocus()) {
            VTermPos position{};
            vterm_state_get_cursorpos(vterm_obtain_state(terminal_.get()),&position);
            painter.setPen(palette().color(QPalette::Text));
            painter.drawRect(position.col*cellWidth,position.row*cellHeight,cellWidth-1,cellHeight-1);
        }
    }

    void wheelEvent(QWheelEvent* event) override {
        scroll_=qBound(0,scroll_+event->angleDelta().y()/40,int(history_.size()));
        update();
        event->accept();
    }
    void focusInEvent(QFocusEvent*) override { update(); }
    void focusOutEvent(QFocusEvent*) override { update(); }
    void inputMethodEvent(QInputMethodEvent* event) override {
        if(input && !event->commitString().isEmpty()) input(event->commitString().toUtf8());
    }
    void keyPressEvent(QKeyEvent* event) override {
        const auto flags=event->modifiers();
        if(flags.testFlag(Qt::ControlModifier) && flags.testFlag(Qt::ShiftModifier)) {
            if(event->key()==Qt::Key_C) { copyScreen(); return; }
            if(event->key()==Qt::Key_V) {
                vterm_keyboard_start_paste(terminal_.get());
                if(input) input(QApplication::clipboard()->text().toUtf8());
                vterm_keyboard_end_paste(terminal_.get());
                return;
            }
        }
        unsigned modifiers=VTERM_MOD_NONE;
        if(flags.testFlag(Qt::ControlModifier)) modifiers|=VTERM_MOD_CTRL;
        if(flags.testFlag(Qt::ShiftModifier)) modifiers|=VTERM_MOD_SHIFT;
        if(flags.testFlag(Qt::AltModifier)) modifiers|=VTERM_MOD_ALT;
        const auto modified=VTermModifier(modifiers);
        const auto key=special(event->key());
        scroll_=0;
        if(key!=VTERM_KEY_NONE) vterm_keyboard_key(terminal_.get(),key,modified);
        else if((modifiers&VTERM_MOD_CTRL) && event->key()>=Qt::Key_A && event->key()<=Qt::Key_Z)
            vterm_keyboard_unichar(terminal_.get(),'a'+event->key()-Qt::Key_A,modified);
        else for(auto character:event->text().toUcs4()) vterm_keyboard_unichar(terminal_.get(),character,modified);
        update();
    }
public:
#ifdef STUDIO_HOST_TEST
    QString visibleText() const {
        QString result;
        for(int y=0;y<rows_;++y) {
            for(int x=0;x<columns_;++x) result+=characters(cell(y,x));
            result+='\n';
        }
        return result;
    }
    bool hasRedCell() const {
        for(int y=0;y<rows_;++y) for(int x=0;x<columns_;++x) {
            auto value=cell(y,x);
            if(value.chars[0]!='R') continue;
            auto fg=color(value.fg,true);
            if(fg.red()>fg.green()+50 && fg.red()>fg.blue()+50) return true;
        }
        return false;
    }
#endif
    std::function<void(QByteArray)> input;
    TerminalConsole() {
        setFocusPolicy(Qt::StrongFocus);
        setAttribute(Qt::WA_InputMethodEnabled);
        setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
        vterm_set_utf8(terminal_.get(),1);
        screen_=vterm_obtain_screen(terminal_.get());
        static const auto callbacks=[] {
            VTermScreenCallbacks result{};
            result.movecursor=cursor;
            result.sb_pushline=saveLine;
            result.sb_popline=lineBack;
            result.sb_clear=clearHistory;
            return result;
        }();
        vterm_screen_set_callbacks(screen_,&callbacks,this);
        vterm_screen_enable_altscreen(screen_,1);
        vterm_screen_reset(screen_,1);
        vterm_output_set_callback(terminal_.get(),[](const char* bytes,std::size_t size,void* opaque) {
            auto& self=*static_cast<TerminalConsole*>(opaque);
            if(self.input) self.input(QByteArray(bytes,size));
        },this);
    }
    void resizeGrid(int columns,int rows) {
        columns_=columns;
        rows_=rows;
        vterm_set_size(terminal_.get(),rows,columns);
        update();
    }
    void appendBytes(const QByteArray& bytes) {
        vterm_input_write(terminal_.get(),bytes.constData(),bytes.size());
        vterm_screen_flush_damage(screen_);
        update();
    }
};
