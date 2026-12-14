#pragma once

#include <QtWidgets>

class CodeEdit : public QPlainTextEdit {
    class Gutter : public QWidget {
        CodeEdit& editor_;
    public:
        explicit Gutter(CodeEdit& editor) : QWidget(&editor), editor_(editor) {}
        void paintEvent(QPaintEvent* event) override { editor_.paintGutter(event); }
    } gutter_;
    int margin_=-1;

    int gutterWidth() const {
        const auto digits=QString::number(qMax(1,blockCount())).size();
        return 12+int(digits)*fontMetrics().horizontalAdvance('9');
    }
    void positionGutter() {
        const auto width=gutterWidth();
        if(margin_!=width) {
            margin_=width;
            setViewportMargins(width,0,0,0);
        }
        const auto rect=contentsRect();
        gutter_.setGeometry(rect.left(),rect.top(),width,rect.height());
    }
    void paintGutter(QPaintEvent* event) {
        QPainter painter(&gutter_);
        painter.fillRect(event->rect(),palette().alternateBase());
        painter.setPen(palette().color(QPalette::Text));
        const auto current=textCursor().blockNumber();
        auto block=firstVisibleBlock();
        auto number=block.blockNumber();
        auto top=qRound(blockBoundingGeometry(block).translated(contentOffset()).top());
        while(block.isValid() && top<=event->rect().bottom()) {
            const auto height=qRound(blockBoundingRect(block).height());
            if(block.isVisible() && top+height>=event->rect().top()) {
                auto font=painter.font();
                font.setBold(number==current);
                painter.setFont(font);
                painter.drawText(0,top,gutter_.width()-5,fontMetrics().height(),Qt::AlignRight,
                                 QString::number(number+1));
            }
            top+=height;
            block=block.next();
            ++number;
        }
    }
protected:
    void resizeEvent(QResizeEvent* event) override {
        QPlainTextEdit::resizeEvent(event);
        positionGutter();
    }
    void keyPressEvent(QKeyEvent* event) override {
        if(event->key()!=Qt::Key_Return || isReadOnly() || textCursor().hasSelection() ||
           event->modifiers()!=Qt::NoModifier) {
            QPlainTextEdit::keyPressEvent(event);
            return;
        }
        auto cursor=textCursor();
        auto line=cursor.block().text().left(cursor.positionInBlock());
        qsizetype prefix=0;
        while(prefix<line.size() && (line[prefix]==' ' || line[prefix]=='\t')) ++prefix;
        cursor.insertText("\n"+line.left(prefix));
        setTextCursor(cursor);
    }

public:
    CodeEdit() : gutter_(*this) {
        connect(this,&QPlainTextEdit::blockCountChanged,this,[this]{positionGutter();});
        connect(this,&QPlainTextEdit::cursorPositionChanged,this,[this]{gutter_.update();});
        connect(this,&QPlainTextEdit::updateRequest,this,[this](const QRect& rect,int dy){
            if(dy) gutter_.scroll(0,dy);
            else gutter_.update(0,rect.y(),gutter_.width(),rect.height());
            if(rect.contains(viewport()->rect())) positionGutter();
        });
        positionGutter();
    }
};
