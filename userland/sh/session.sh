# Scripted shell session: sh-demo writes this file to the file service as /test.sh and sh runs it.
# The boot test (scripts/ktest.sh) checks the console output line by line.
echo sh: session start
mkdir /home
mkdir -p /home/user/docs
cd /home/user
pwd
echo hello world > docs/a.txt
echo second line >> docs/a.txt
cat docs/a.txt
cp docs/a.txt docs/b.txt
ls docs
ls -l docs
mv docs/b.txt /home/c.txt
ls /home
wc docs/a.txt
cat docs/a.txt | grep second | wc
cat docs/a.txt | head -n 1 > first.txt
cat first.txt
echo pipeline-status=$?
cat /nonexistent
echo cat-status=$?
mkdir /home/user/docs
echo mkdir-status=$?
rm docs
echo rm-status=$?
false || echo or-ran
true && echo and-ran
false && echo and-skipped
echo 'single $? quoted' "double $?"
echo 'unterminated
echo wildcard *
echo bad $HOME
nosuchcmd
echo notfound-status=$?
cat docs/a.txt docs/a.txt > /big1
cat /big1 /big1 > /big2
cat /big2 /big2 > /big3
cat /big3 /big3 > /big4
cat /big4 /big4 > /big5
cat /big5 /big5 > /big6
cat /big6 /big6 > /big7
cat /big7 /big7 > /big8
cat /big8 /big8 > /big9
cat /big9 /big9 > /big10
wc -c /big10
echo $(cat /big9) | wc -c
echo "$(cat /big10 /big1; echo no > /subst-no)"
echo subst-status=$?
ls /subst-no
cp docs/a.txt /big11
cp /big10 /big11
wc -c /big11
echo 'echo nested script ran' > /nested.sh
sh /nested.sh
run hello
echo run-status=$?
run nosuchprog
bg spin
ps | head -n 1
ps | grep spin
echo jobs-seen=$(jobs | grep -c spin)
help | head -n 1 > /help.txt
id >> /help.txt
cat /help.txt
rm /help.txt
kill $!
wait $!
echo killed-status=$?
kill 1
mkdir /g
touch /g/x.txt /g/y.txt
echo glob /g/*.txt
echo nomatch /g/*.zzz
ls /g | grep y. | wc
cat /big10 | head -n 1
echo broken-pipe-status=$?
ls / | ls / | ls / | ls / | ls / | ls / | ls / | ls / | ls / | ls / | ls / | ls / | ls / | ls / | ls / | ls / | ls / | ls / | ls / | ls /
echo emfile-status=$?
echo after-emfile
echo bgjob &
wait
echo wait-status=$?
cat < /g/x.txt
echo none | cat > /g/z.txt
cat /g/z.txt
cat /nonexistent2 2> /g/err.txt
echo err-status=$?
cat /g/err.txt
cat /nonexistent3 /g/z.txt 2>&1 | wc -l
cat /nonexistent4 >> /g/both.txt 2>&1
cat /g/both.txt
V=varvalue
echo var=$V "quoted $V" 'single $V' esc\$V
echo "${V}s: $(echo $V | wc -c; id) $(V=inner; cd /; pwd; exit 3)" $(pwd)
X=$(false)
echo assign-status=$?
unset X
echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo $(echo eight deep))))))))
unset V
echo $V
rm -r /g
rm -r docs
rm -r /big1 /big2 /big3 /big4 /big5 /big6 /big7 /big8 /big9 /big10 /big11
rm /nested.sh /home/user/first.txt /home/c.txt
ls /home/user
ls /
N=nnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnn
mkdir /$N
P=/$N/$N/$N/$N/$N/$N/$N/$N/$N/$N/$N/$N/$N/$N/$N
mkdir -p $P
echo found at the end of a 3842-byte path > $P/f
cat $P/f
cp $P/f $P/g
mv $P/g $P/h
ls $P
ls /$N
cd $P
pwd | wc -c
grep -c path h
cd /home/user
rm -r /$N
echo long-paths-status=$?
unset N
unset P
echo read through a link > /ln-file
ln -s /ln-file /ln-soft
ln /ln-file /ln-hard
readlink /ln-soft
cat /ln-soft
ls -l /ln-soft
stat /ln-hard
mkdir /ln-dir
ln -s /ln-file /ln-dir/inside
rm -r /ln-dir
cat /ln-hard
rm /ln-soft /ln-hard /ln-file
mkdir /ft && stat /ft && rmdir /ft && tail -n 1 /test.sh && sleep 1 && uptime && date && echo 'sh: every utility ran'
echo sh: session end
exit 0
