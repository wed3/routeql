WITH RECURSIVE
input AS (
    SELECT hex(:packet) AS h, length(:packet) AS n
    WHERE typeof(:packet)='blob'
        AND length(:packet) BETWEEN 20 AND 1500
        AND EXISTS (SELECT 1 FROM interfaces WHERE name=:ingress)
),
offsets(i) AS (
    SELECT 0 FROM input
    UNION ALL
    SELECT i+1 FROM offsets WHERE i<19
),
octets AS MATERIALIZED (
    SELECT i,
        16*(instr('0123456789ABCDEF',substr(h,2*i+1,1))-1)
        + (instr('0123456789ABCDEF',substr(h,2*i+2,1))-1) AS b
    FROM offsets,input
),
header AS MATERIALIZED (
    SELECT h,n,
        (SELECT b FROM octets WHERE i=0)>>4 AS version,
        ((SELECT b FROM octets WHERE i=0)&15)*4 AS ihl,
        (SELECT b FROM octets WHERE i=2)*256
            +(SELECT b FROM octets WHERE i=3) AS total_length,
        (SELECT b FROM octets WHERE i=6)*256
            +(SELECT b FROM octets WHERE i=7) AS fragment,
        (SELECT b FROM octets WHERE i=8) AS ttl,
        (SELECT b FROM octets WHERE i=9) AS protocol,
        (SELECT sum(b << (8*(15-i))) FROM octets WHERE i BETWEEN 12 AND 15) AS source,
        (SELECT sum(b << (8*(19-i))) FROM octets WHERE i BETWEEN 16 AND 19) AS destination
    FROM input
),
ip_words AS (
    SELECT a.b*256+b.b AS word
    FROM octets a JOIN octets b ON b.i=a.i+1
    WHERE a.i%2=0
),
ip_fold(n) AS (
    SELECT sum(word) FROM ip_words
    UNION ALL
    SELECT (n&65535)+(n>>16) FROM ip_fold WHERE n>65535
),
valid AS MATERIALIZED (
    SELECT * FROM header
    WHERE version=4 AND ihl=20 AND total_length=n
        AND (fragment&32768)=0
        AND NOT ((fragment&16384)!=0 AND (fragment&16383)!=0)
        AND ((fragment&8192)=0 OR (n-20)%8=0)
        AND (source>>24) BETWEEN 1 AND 223
        AND (destination>>24) BETWEEN 1 AND 223
        AND (source>>24)!=127
        AND (destination>>24)!=127
        AND NOT EXISTS (SELECT 1 FROM interfaces WHERE address=destination)
        AND (SELECT n FROM ip_fold WHERE n<=65535)=65535
),
lookup AS MATERIALIZED (
    SELECT valid.*,
        (SELECT egress FROM routes
         WHERE (destination & ((4294967295 << (32-prefix)) & 4294967295))=network
         ORDER BY prefix DESC,metric,egress LIMIT 1) AS next_port,
        (SELECT egress FROM routes
         WHERE (source & ((4294967295 << (32-prefix)) & 4294967295))=network
         ORDER BY prefix DESC,metric,egress LIMIT 1) AS return_port
    FROM valid
),
decision AS MATERIALIZED (
    SELECT *,
        CASE WHEN ttl<=1 THEN 'time-exceeded'
             WHEN next_port IS NULL THEN 'unreachable'
             ELSE 'forward' END AS action
    FROM lookup
),
draft(egress,action,h) AS MATERIALIZED (
    SELECT next_port,action,
        substr(h,1,16)||printf('%02X',ttl-1)
        ||substr(h,19,2)||'0000'||substr(h,25)
    FROM decision WHERE action='forward'
    UNION ALL
    SELECT return_port,action,
        printf('4500%04X0000400040010000',28+min(n,28))
        ||printf('%08X',interfaces.address)||printf('%08X',source)
        ||CASE WHEN action='time-exceeded' THEN '0B00' ELSE '0300' END
        ||'000000000000'||substr(h,1,2*min(n,28))
    FROM decision JOIN interfaces ON interfaces.name=return_port
    WHERE action!='forward'
        AND (fragment&8191)=0
        AND NOT (protocol=1 AND substr(h,41,2) IN ('03','04','05','0B','0C'))
),
reply_offsets(i) AS (
    SELECT 0 FROM draft
    UNION ALL
    SELECT i+1 FROM reply_offsets,draft
    WHERE i+1<CASE WHEN action='forward' THEN 20 ELSE length(h)/2 END
),
reply_octets AS MATERIALIZED (
    SELECT i,
        16*(instr('0123456789ABCDEF',substr(h,2*i+1,1))-1)
        + (instr('0123456789ABCDEF',substr(h,2*i+2,1))-1) AS b
    FROM reply_offsets,draft
),
reply_words AS (
    SELECT CASE WHEN a.i<20 THEN 'ip' ELSE 'icmp' END AS section,
           a.b*256+coalesce(b.b,0) AS word
    FROM reply_octets a LEFT JOIN reply_octets b ON b.i=a.i+1
    WHERE a.i%2=0
),
reply_fold(section,n) AS (
    SELECT section,sum(word) FROM reply_words GROUP BY section
    UNION ALL
    SELECT section,(n&65535)+(n>>16) FROM reply_fold WHERE n>65535
),
checksums AS (
    SELECT
        (SELECT (~n)&65535 FROM reply_fold WHERE section='ip' AND n<=65535) AS ip_checksum,
        (SELECT (~n)&65535 FROM reply_fold WHERE section='icmp' AND n<=65535) AS icmp_checksum
)
SELECT egress,action,
    substr(h,1,20)||printf('%04X',ip_checksum)
    ||CASE WHEN action='forward' THEN substr(h,25)
        ELSE substr(h,25,20)||printf('%04X',icmp_checksum)||substr(h,49)
      END AS packet
FROM draft,checksums;
