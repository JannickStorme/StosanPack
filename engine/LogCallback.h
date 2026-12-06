#pragma once
#ifndef _logcallback_h_
#define _logcallback_h_

#ifdef __cplusplus
extern "C" {
#endif


/*************************************************************************
* Function prototypes
*************************************************************************/

typedef void (WINAPI *lpfLogString) (PCHAR);
void LogString(PCHAR szLog);

#ifdef __cplusplus
}
#endif

#endif /* _logcallback_h_ */