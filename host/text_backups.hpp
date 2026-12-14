#pragma once

#include "text_format.hpp"
#include "protocol.hpp"
#include <QtWidgets>
#include <functional>

// Dialogs own no durable state. Close them on session change: the only
// restore capability comes from a fresh preview of this specific backup.
namespace text_backups {
using Submit=std::function<void(QJsonObject)>;

inline QDialog* panel(QWidget* parent,const QString& title) {
    auto dialog=new QDialog(parent);
    dialog->setAttribute(Qt::WA_DeleteOnClose);
    dialog->setWindowTitle(title);
    dialog->setWindowModality(Qt::WindowModal);
    return dialog;
}

inline void list(QWidget* parent,const QJsonObject& data,Submit submit) {
    auto dialog=panel(parent,"文本备份历史");
    auto layout=new QVBoxLayout(dialog);
    auto table=new QTreeWidget(dialog);
    table->setObjectName("textBackupList");
    table->setRootIsDecorated(false);
    table->setHeaderLabels({"时间（本地）","大小","范围","可恢复"});
    table->header()->setSectionResizeMode(QHeaderView::ResizeToContents);
    layout->addWidget(table);
    for(const auto& value:data["backups"].toArray()) {
        if(table->topLevelItemCount()>=128) break;
        const auto row=value.toObject();
        const auto id=row["id"].toString();
        const auto bytes=row["size"].toInteger(-1),ms=row["created_ms"].toInteger(-1);
        if(id.isEmpty() || id.size()>256 || bytes<0 || ms<0) continue;
        const bool region=row["region"].toBool(true);
        const bool full=!region && row["restorable"].toBool() && bytes<=qint64(studio::maxTransfer);
        auto item=new QTreeWidgetItem(table,{QDateTime::fromMSecsSinceEpoch(ms).toString("yyyy-MM-dd hh:mm:ss.zzz"),
            QLocale().formattedDataSize(bytes),region?"区间":"整份",full?"是":"否"});
        if(full) {
            item->setData(0,Qt::UserRole,id);
            item->setData(0,Qt::UserRole+1,bytes);
        } else item->setDisabled(true);
        if(full && !table->currentItem()) table->setCurrentItem(item);
    }
    auto note=new QLabel(table->topLevelItemCount()?"区间备份不可整份恢复。请先预览，确认后才会替换原文件。":"没有可用的备份。",dialog);
    note->setWordWrap(true);
    layout->addWidget(note);
    auto buttons=new QDialogButtonBox(QDialogButtonBox::Close,dialog);
    auto preview=buttons->addButton("预览并比较",QDialogButtonBox::ActionRole);
    preview->setObjectName("previewTextBackup");
    preview->setEnabled(table->currentItem() && !table->currentItem()->isDisabled());
    QObject::connect(buttons,&QDialogButtonBox::rejected,dialog,&QDialog::reject);
    QObject::connect(preview,&QPushButton::clicked,dialog,[dialog,table,submit]{
        const auto item=table->currentItem();
        if(!item || item->isDisabled()) return;
        const auto id=item->data(0,Qt::UserRole).toString();
        if(id.isEmpty()) return;
        dialog->accept();
        submit({{"operation","PREVIEW_TEXT_BACKUP"},{"backup_id",id},{"offset",0},{"max_bytes",96*1024},
                {"editor_backup_size",item->data(0,Qt::UserRole+1).toLongLong()}});
    });
    layout->addWidget(buttons);
    dialog->resize(590,310);
    dialog->open();
}

inline void preview(QWidget* parent,const QString& path,const QString& current,qint64 currentOffset,
                    const QJsonObject& data,Submit submit) {
    auto dialog=panel(parent,"恢复前比较 · 只读");
    auto layout=new QVBoxLayout(dialog);
    auto info=new QLabel(dialog);
    info->setTextFormat(Qt::PlainText);
    info->setWordWrap(true);
    const auto offset=data["offset"].toInteger(),end=offset+data["page_bytes"].toInteger();
    const auto size=data["size"].toInteger();
    const auto id=data["backup_id"].toString(),token=data["confirm_token"].toString();
    const auto bytes=QLocale().formattedDataSize(size);
    info->setText(QString("%1\n备份字节 %2–%3 / %4。恢复会替换整个文件，而非仅替换可见页。")
        .arg(path).arg(offset).arg(end).arg(size));
    layout->addWidget(info);
    auto split=new QHBoxLayout;
    layout->addLayout(split);
    auto pane=[&](const QString& label,const QString& content,const char* name){
        auto group=new QGroupBox(label,dialog);
        auto column=new QVBoxLayout(group);
        auto view=new QPlainTextEdit(group);
        view->setObjectName(name);
        view->setReadOnly(true);
        view->setLineWrapMode(QPlainTextEdit::NoWrap);
        view->setPlainText(content);
        column->addWidget(view);
        split->addWidget(group);
    };
    pane(QString("当前编辑页 · 偏移 %1").arg(currentOffset),current,"currentTextForRestore");
    pane(QString("备份页 · 偏移 %1").arg(offset),RemoteTextFormat(data["text"].toString()).normalized,"backupTextForRestore");
    auto buttons=new QDialogButtonBox(QDialogButtonBox::Cancel,dialog);
    QObject::connect(buttons,&QDialogButtonBox::rejected,dialog,&QDialog::reject);
    auto page=[&](QString title,qint64 position) {
        auto button=buttons->addButton(title,QDialogButtonBox::ActionRole);
        QObject::connect(button,&QPushButton::clicked,dialog,[dialog,submit,id,position,size]{
            dialog->accept();
            submit({{"operation","PREVIEW_TEXT_BACKUP"},{"backup_id",id},{"offset",position},
                    {"max_bytes",96*1024},{"editor_backup_size",size}});
        });
    };
    if(offset>0) page("回到首页",0);
    if(end<size && end>offset) page("下一页",end);
    auto restore=buttons->addButton("恢复整份备份…",QDialogButtonBox::DestructiveRole);
    restore->setObjectName("restoreTextBackup");
    layout->addWidget(buttons);
    auto deadline=QDeadlineTimer(29000);
    QTimer::singleShot(29000,dialog,[restore,info]{
        restore->setEnabled(false);
        info->setText("恢复确认已过期，请重新预览。");
    });
    QObject::connect(restore,&QPushButton::clicked,dialog,[=]{
        if(deadline.hasExpired()) return;
        auto confirm=new QMessageBox(QMessageBox::Warning,"确认整份恢复",
            "将用选中的备份替换整个设备文件，是否继续？",QMessageBox::Yes|QMessageBox::Cancel,dialog);
        confirm->setObjectName("confirmTextRestore");
        confirm->setTextFormat(Qt::PlainText);
        confirm->setInformativeText(path+"\n"+bytes);
        confirm->setDefaultButton(QMessageBox::Cancel);
        confirm->setAttribute(Qt::WA_DeleteOnClose);
        QObject::connect(confirm,&QDialog::finished,dialog,[=](int result){
            if(result!=QMessageBox::Yes || deadline.hasExpired() || !dialog->isVisible()) return;
            dialog->accept();
            submit({{"operation","RESTORE_TEXT_BACKUP"},{"backup_id",id},{"confirm_token",token},
                    {"editor_backup_size",size}});
        });
        confirm->open();
    });
    dialog->resize(860,480);
    dialog->open();
}
}
