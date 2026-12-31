# Activity: Security Log Analyzer
#Alaa Khaled Albustanji

FILE_NAME = "events.txt"
REPORT_FILE = "security_report.txt"
INVALID_FILE = "invalid_events.txt"
limit=3


def read_file(name):
    lines=[]
    try:
        f=open(name,"r",encoding="utf-8")
        for line in f:
            clean = line.strip()
            if clean!="":
                lines.append(clean)
        f.close()
        return lines
    except FileNotFoundError:
        print("Error: file '"+name+"' not found.")
        return None



def parse_line(rec):
    commas = []
    i=0
    while i<len(rec):
        if rec[i] == ",":
            commas.append(i)
        i=i+1

    if len(commas) != 2:
        return None

    c1=commas[0]
    c2 = commas[1]

    user=rec[:c1].strip()
    ip=rec[c1+1 : c2].strip()
    status = rec[c2 + 1 :].strip()

    if user == "" or ip=="" or status=="":
        return None

    if status != "SUCCESS" and status!="FAILED":
        return None

    return [user,ip,status]





def analyze(name, thresh):
    lines = read_file(name)
    if lines is None:
        return None

    if len(lines)==0:
        print("Error: input file is empty.")
        return None

    total=len(lines)
    valid = 0
    invalid=[]
    status_count={"SUCCESS":0,"FAILED":0}
    failed_users = {}
    failed_ips={}

    for line in lines:
        data=parse_line(line)
        if data is None:
            invalid.append(line)
        else:
            valid=valid+1
            user = data[0]
            ip=data[1]
            status = data[2]
            status_count[status]=status_count[status]+1

            if status=="FAILED":
                if user in failed_users:
                    failed_users[user]=failed_users[user]+1
                else:
                    failed_users[user] = 1

                if ip in failed_ips:
                    failed_ips[ip] = failed_ips[ip] + 1
                else:
                    failed_ips[ip]=1

    ok=status_count["SUCCESS"]
    failed = status_count["FAILED"]

    if valid>0:
        pct=(failed/valid)*100
    else:
        pct = 0.0

    # suspicious users and ips
    bad_users=[]
    for u in failed_users:
        if failed_users[u]>=thresh:
            bad_users.append(u)

    bad_ips = []
    for ip in failed_ips:
        if failed_ips[ip] >= thresh:
            bad_ips.append(ip)

    # highest failed attempts
    if len(failed_users)==0:
        top = []
        max_f=0
    else:
        max_f = 0
        for u in failed_users:
            if failed_users[u]>max_f:
                max_f=failed_users[u]
        top=[]
        for u in failed_users:
            if failed_users[u]==max_f:
                top.append(u)

    # 2 decimals
    rounded=round(pct,2)
    s=str(rounded)
    dot=-1
    for i in range(len(s)):
        if s[i]==".":
            dot=i
    if dot==-1:
        pct_str=s+".00"
    else:
        dec_len=len(s)-dot-1
        if dec_len==1:
            pct_str=s+"0"
        else:
            pct_str=s

    # join lists manually
    if len(bad_users)==0:
        bad_u_str="None"
    else:
        bad_u_str=bad_users[0]
        for i in range(1,len(bad_users)):
            bad_u_str=bad_u_str+", "+bad_users[i]

    if len(bad_ips)==0:
        bad_i_str="None"
    else:
        bad_i_str=bad_ips[0]
        for i in range(1,len(bad_ips)):
            bad_i_str=bad_i_str+", "+bad_ips[i]

    if len(top)==0:
        top_str="None"
    else:
        top_str=top[0]
        for i in range(1,len(top)):
            top_str=top_str+", "+top[i]

    inv_f=open(INVALID_FILE,"w",encoding="utf-8")
    for rec in invalid:
        inv_f.write(rec+"\n")
    inv_f.close()

    rep=""
    rep=rep+"========== SECURITY LOG REPORT ==========\n"
    rep=rep+"Total Records: "+str(total)+"\n"
    rep=rep+"Valid Records: "+str(valid)+"\n"
    rep=rep+"Invalid Records: "+str(len(invalid))+"\n"
    rep=rep+"Successful Logins: "+str(ok)+"\n"
    rep=rep+"Failed Logins: "+str(failed)+"\n"
    rep=rep+"Failure Percentage: "+pct_str+"%\n\n"

    rep=rep+"FAILED ATTEMPTS BY USER\n"
    if len(failed_users)==0:
        rep=rep+"None\n"
    else:
        for u in failed_users:
            rep=rep+u+": "+str(failed_users[u])+"\n"

    rep=rep+"\nFAILED ATTEMPTS BY IP ADDRESS\n"
    if len(failed_ips)==0:
        rep=rep+"None\n"
    else:
        for ip in failed_ips:
            rep=rep+ip+": "+str(failed_ips[ip])+"\n"

    rep=rep+"\nSUSPICIOUS ACTIVITY\n"
    rep=rep+"Suspicious User: "+bad_u_str+"\n"
    rep=rep+"Suspicious IP: "+bad_i_str+"\n"
    rep=rep+"Highest Failed Attempts: "+top_str+" ("+str(max_f)+")\n"

    if len(bad_users)>0 or len(bad_ips)>0:
        rep=rep+"Security Alert: Suspicious activity detected!\n"
    else:
        rep=rep+"Security Alert: No suspicious activity detected.\n"

    rep=rep+"=========================================\n"

    rep_f=open(REPORT_FILE,"w",encoding="utf-8")
    rep_f.write(rep)
    rep_f.close()

    print("Analysis done. Report saved to "+REPORT_FILE)
    return {
        "failed_users":failed_users,
        "failed_ips":failed_ips,
        "bad_users":bad_users,
        "bad_ips":bad_ips,
        "report":rep
    }



def main():
    thresh=limit
    last_data=None

    while True:
        print("\n===== SECURITY LOG ANALYZER =====")
        print("1. Analyze a log file")
        print("2. Display the security report")
        print("3. Display suspicious users")
        print("4. Change the failed login threshold")
        print("5. Exit")

        choice=input("Enter your choice: ").strip()

        if choice=="1":
            fname=input("Enter log filename (default events.txt): ").strip()
            if fname=="":
                fname=FILE_NAME
            res=analyze(fname,thresh)
            if res is not None:
                last_data=res

        elif choice=="2":
            try:
                f=open(REPORT_FILE,"r",encoding="utf-8")
                print("\n"+f.read())
                f.close()
            except FileNotFoundError:
                print("No report found yet. Run option 1 first.")

        elif choice=="3":
            if last_data is None:
                print("No analysis data yet. Run option 1 first.")
            else:
                bad_u=last_data["bad_users"]
                if len(bad_u)==0:
                    print("No suspicious users found (threshold = "+str(thresh)+").")
                else:
                    print("Suspicious users:")
                    for u in bad_u:
                        print("- "+u+" ("+str(last_data["failed_users"][u])+" failed)")

        elif choice=="4":
            val=input("Enter new failed login threshold: ").strip()
            try:
                new_t=int(val)
                if new_t<1:
                    print("Threshold must be at least 1.")
                else:
                    thresh=new_t
                    print("Threshold updated to "+str(thresh))
                    if last_data is not None:
                        bu=[]
                        for u in last_data["failed_users"]:
                            if last_data["failed_users"][u]>=thresh:
                                bu.append(u)
                        bi=[]
                        for ip in last_data["failed_ips"]:
                            if last_data["failed_ips"][ip]>=thresh:
                                bi.append(ip)
                        last_data["bad_users"]=bu
                        last_data["bad_ips"]=bi
            except ValueError:
                print("Invalid input. Enter a whole number.")

        elif choice=="5":
            print("Exiting...")
            break

        else:
            print("Invalid choice, try 1-5.")



main()