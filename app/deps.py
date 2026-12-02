from fastapi import HTTPException, Depends

def require_approval(action: str):
    def dependency(approval_id: str, params: dict, conn=Depends(...)):
        #if not consume_approval(conn, approval_id, action, params):
            raise HTTPException(status_code=403, detail="Approval tidak valid, sudah dipakai, atau sudah kedaluwarsa.")
        #return True
    return dependency
