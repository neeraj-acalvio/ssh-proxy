FROM ubuntu:latest
RUN apt-get update && apt-get install -y openssh-server
# RUN mkdir /var/run/sshd
# Set a password (change 'your_password' immediately!)
RUN echo 'root:your_password' | chpasswd
# Allow root login via SSH (use with caution)
RUN sed -i 's/#PermitRootLogin prohibit-password/PermitRootLogin yes/' /etc/ssh/sshd_config
EXPOSE 22
CMD ["/usr/sbin/sshd", "-D"]