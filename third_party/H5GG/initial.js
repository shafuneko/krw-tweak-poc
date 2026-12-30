window.onerror=h5gg_js_error_handler=function(message, url, line, column, error) {
    console.log('log---onerror::::', message, url, line, column, error);
    var lang=(navigator.language||'').toLowerCase();
    var isZh=lang.indexOf("zh-")==0;
    var isJa=lang.indexOf("ja")==0;
    var fname=isZh ? '(匿名脚本)' : (isJa ? '(匿名コード)' : "(anonymous code)");
    try {
        fname = new URL(url);
        fname = decodeURI(fname.pathname);
        fname = fname.substring(fname.lastIndexOf('/')+1);
    } catch(e) {}
    
    if(isZh)
        alert('JS错误 在'+fname+'第'+line+'行第'+column+"列:\n\n"+message);
    else if(isJa)
        alert('JS エラー: '+fname+' の '+line+' 行目 '+column+' 列目:\n\n'+message);
    else
        alert('JSError in:'+fname+' line:'+line+' column:'+column+"\n\n"+message);
};
