#!/usr/bin/env python3
"""
测试pcap生成脚本 - 生成包含正常DNS请求和模拟DNS隧道通信的pcap文件
"""

import argparse
import base64
import random
import time
from typing import List, Tuple

try:
    from scapy.all import Ether, IP, UDP, DNS, DNSQR, wrpcap
    HAS_SCAPY = True
except ImportError:
    HAS_SCAPY = False


class TestPCAPGenerator:
    """测试pcap生成器"""
    
    def __init__(self):
        # 正常DNS查询的域名列表
        self.normal_domains = [
            'www.google.com',
            'www.baidu.com',
            'www.github.com',
            'www.stackoverflow.com',
            'www.reddit.com',
            'www.twitter.com',
            'www.facebook.com',
            'www.instagram.com',
            'www.linkedin.com',
            'www.youtube.com',
            'mail.google.com',
            'drive.google.com',
            'docs.google.com',
            'calendar.google.com',
            'maps.google.com',
            'www.amazon.com',
            'www.microsoft.com',
            'www.apple.com',
            'www.netflix.com',
            'www.spotify.com',
            'api.github.com',
            'raw.githubusercontent.com',
            'cdn.jsdelivr.net',
            'cdnjs.cloudflare.com',
            'fonts.googleapis.com'
        ]
        
        # 隧道域名（用于模拟DNS隧道）
        # 使用简单的二级域名，这样分析工具可以正确识别
        # 固定使用第一个域名，方便验证
        self.tunnel_domains = [
            'evil.com',
            'exfiltrate.io',
            'stealthy.net'
        ]
        self.default_tunnel_domain = self.tunnel_domains[0]
        
        # 测试字符串（将被编码到子域名中）
        self.test_message = "这是一个秘密消息，通过DNS隧道传输！Secret message transmitted via DNS tunnel! @#$%^&*()"
    
    def encode_to_subdomains(self, data: str, encoding: str = 'base64', 
                              max_label_length: int = 63) -> List[str]:
        """
        将数据编码为子域名标签列表
        
        参数:
            data: 要编码的数据
            encoding: 编码方式 ('base64', 'base64url', 'hex')
            max_label_length: 每个DNS标签的最大长度（通常63）
            
        返回:
            子域名标签列表
        """
        # 转换为字节
        if isinstance(data, str):
            data_bytes = data.encode('utf-8')
        else:
            data_bytes = data
        
        # 编码
        if encoding == 'base64':
            encoded = base64.b64encode(data_bytes).decode('ascii')
            # 移除填充字符，因为DNS子域名不允许'='
            encoded = encoded.rstrip('=')
        elif encoding == 'base64url':
            # URL安全的Base64，替换'+'和'/'
            encoded = base64.urlsafe_b64encode(data_bytes).decode('ascii')
            encoded = encoded.rstrip('=')
        elif encoding == 'hex':
            encoded = data_bytes.hex()
        else:
            raise ValueError(f"不支持的编码方式: {encoding}")
        
        # 拆分为多个标签，每个标签不超过max_label_length
        labels = []
        for i in range(0, len(encoded), max_label_length):
            label = encoded[i:i + max_label_length]
            labels.append(label)
        
        return labels
    
    def create_dns_packet(self, qname: str, src_ip: str = '192.168.1.100',
                           dst_ip: str = '8.8.8.8', src_port: int = None,
                           timestamp: float = None) -> Tuple:
        """
        创建DNS查询数据包
        
        参数:
            qname: 查询的域名
            src_ip: 源IP地址
            dst_ip: 目标IP地址（DNS服务器）
            src_port: 源端口（随机生成）
            timestamp: 数据包时间戳
            
        返回:
            (数据包, 时间戳)
        """
        if src_port is None:
            src_port = random.randint(1024, 65535)
        
        # 构建数据包
        ether = Ether()
        ip = IP(src=src_ip, dst=dst_ip)
        udp = UDP(sport=src_port, dport=53)
        
        # DNS查询
        dns = DNS(
            id=random.randint(0, 65535),
            qr=0,  # 查询
            opcode=0,  # 标准查询
            rd=1,  # 期望递归
            qdcount=1,
            ancount=0,
            nscount=0,
            arcount=0,
            qd=DNSQR(qname=qname, qtype=1, qclass=1)  # A记录查询
        )
        
        packet = ether / ip / udp / dns
        
        if timestamp is None:
            timestamp = time.time()
        
        return (packet, timestamp)
    
    def generate_normal_queries(self, count: int, base_time: float,
                                 src_ip: str = '192.168.1.100') -> List[Tuple]:
        """
        生成正常的DNS查询
        
        参数:
            count: 生成的查询数量
            base_time: 基准时间
            src_ip: 源IP地址
            
        返回:
            数据包列表 [(packet, timestamp), ...]
        """
        packets = []
        
        for i in range(count):
            # 随机选择一个正常域名
            domain = random.choice(self.normal_domains)
            if not domain.endswith('.'):
                domain += '.'
            
            # 随机时间间隔（1-10秒）
            time_offset = random.uniform(1, 10) * (i + 1)
            timestamp = base_time + time_offset
            
            packet, _ = self.create_dns_packet(
                qname=domain,
                src_ip=src_ip,
                timestamp=timestamp
            )
            packets.append((packet, timestamp))
        
        return packets
    
    def generate_tunnel_queries(self, message: str, base_time: float,
                                 tunnel_domain: str = None,
                                 encoding: str = 'base64',
                                 src_ip: str = '192.168.1.101',
                                 labels_per_query: int = 3,
                                 interval: float = 0.5) -> Tuple[List[Tuple], str]:
        """
        生成模拟DNS隧道的查询
        
        参数:
            message: 要传输的消息
            base_time: 基准时间
            tunnel_domain: 隧道域名
            encoding: 编码方式
            src_ip: 源IP地址
            labels_per_query: 每个查询包含的子域名标签数量
            interval: 查询间隔（秒）
            
        返回:
            (数据包列表, 使用的编码方式)
        """
        if tunnel_domain is None:
            tunnel_domain = random.choice(self.tunnel_domains)
        
        # 确保域名以点结尾
        if not tunnel_domain.endswith('.'):
            tunnel_domain += '.'
        
        # 编码消息为子域名标签
        labels = self.encode_to_subdomains(message, encoding=encoding)
        
        packets = []
        
        # 将标签分组到多个查询中
        for i in range(0, len(labels), labels_per_query):
            query_labels = labels[i:i + labels_per_query]
            
            # 构建完整域名: label1.label2.label3.tunnel-domain.com.
            full_qname = '.'.join(query_labels) + '.' + tunnel_domain
            
            # 计算时间戳
            query_index = i // labels_per_query
            timestamp = base_time + (query_index * interval)
            
            packet, _ = self.create_dns_packet(
                qname=full_qname,
                src_ip=src_ip,
                timestamp=timestamp
            )
            packets.append((packet, timestamp))
        
        return packets, encoding
    
    def generate_mixed_pcap(self, output_path: str, 
                             normal_count: int = 50,
                             tunnel_message: str = None,
                             encoding: str = 'base64') -> dict:
        """
        生成混合了正常DNS查询和隧道通信的pcap文件
        
        参数:
            output_path: 输出pcap文件路径
            normal_count: 正常查询数量
            tunnel_message: 隧道中传输的消息
            encoding: 编码方式
            
        返回:
            生成信息字典
        """
        if tunnel_message is None:
            tunnel_message = self.test_message
        
        base_time = time.time()
        
        # 生成正常查询
        print(f"正在生成 {normal_count} 个正常DNS查询...")
        normal_packets = self.generate_normal_queries(
            count=normal_count,
            base_time=base_time
        )
        
        # 生成隧道查询
        print(f"正在生成DNS隧道查询（编码方式: {encoding}）...")
        print(f"原始消息: {tunnel_message[:100]}...")
        
        # 固定使用默认隧道域名，方便验证
        used_tunnel_domain = self.default_tunnel_domain
        
        tunnel_packets, used_encoding = self.generate_tunnel_queries(
            message=tunnel_message,
            base_time=base_time + 5,  # 比正常查询晚5秒开始
            tunnel_domain=used_tunnel_domain,  # 固定域名
            encoding=encoding
        )
        
        print(f"生成了 {len(tunnel_packets)} 个隧道查询")
        print(f"使用隧道域名: {used_tunnel_domain}")
        
        # 混合所有数据包并按时间排序
        all_packets = normal_packets + tunnel_packets
        all_packets.sort(key=lambda x: x[1])
        
        # 提取数据包（scapy需要单独设置时间戳）
        packets_only = []
        for packet, timestamp in all_packets:
            packet.time = timestamp
            packets_only.append(packet)
        
        # 保存为pcap文件
        print(f"正在保存到 {output_path}...")
        wrpcap(output_path, packets_only)
        
        # 返回生成信息
        result = {
            'output_file': output_path,
            'total_packets': len(packets_only),
            'normal_queries': len(normal_packets),
            'tunnel_queries': len(tunnel_packets),
            'encoding': used_encoding,
            'original_message': tunnel_message,
            'message_length': len(tunnel_message),
            'tunnel_domain': used_tunnel_domain,
            'normal_domains_sample': random.sample(self.normal_domains, min(5, len(self.normal_domains)))
        }
        
        return result


def main():
    """主函数"""
    parser = argparse.ArgumentParser(
        description='测试pcap生成工具 - 生成包含正常DNS请求和模拟DNS隧道通信的pcap文件',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
示例用法:
  # 基本生成
  python generate_test_pcap.py -o test_capture.pcap
  
  # 自定义测试消息
  python generate_test_pcap.py -o test_capture.pcap -m "我的秘密消息"
  
  # 使用不同编码方式
  python generate_test_pcap.py -o test_capture.pcap -e hex
  
  # 自定义正常查询数量
  python generate_test_pcap.py -o test_capture.pcap -n 100
        '''
    )
    
    parser.add_argument('-o', '--output', required=True,
                        help='输出的PCAP文件路径')
    parser.add_argument('-m', '--message', default=None,
                        help='要在隧道中传输的测试消息（默认使用预设消息）')
    parser.add_argument('-e', '--encoding', default='base64',
                        choices=['base64', 'base64url', 'hex'],
                        help='编码方式（默认: base64）')
    parser.add_argument('-n', '--normal-count', type=int, default=50,
                        help='正常DNS查询数量（默认: 50）')
    parser.add_argument('-i', '--info-output', default=None,
                        help='保存生成信息到JSON文件')
    
    args = parser.parse_args()
    
    # 检查scapy
    if not HAS_SCAPY:
        print("错误: 请安装scapy库: pip install scapy")
        return 1
    
    try:
        # 创建生成器
        generator = TestPCAPGenerator()
        
        # 生成pcap
        result = generator.generate_mixed_pcap(
            output_path=args.output,
            normal_count=args.normal_count,
            tunnel_message=args.message,
            encoding=args.encoding
        )
        
        # 打印结果
        print("\n" + "="*80)
        print("PCAP生成完成")
        print("="*80)
        print(f"\n输出文件: {result['output_file']}")
        print(f"总包数: {result['total_packets']}")
        print(f"正常查询: {result['normal_queries']}")
        print(f"隧道查询: {result['tunnel_queries']}")
        print(f"编码方式: {result['encoding']}")
        print(f"原始消息长度: {result['message_length']} 字符")
        print(f"隧道域名: {result['tunnel_domain']}")
        print(f"\n原始消息:")
        print(f"  {result['original_message']}")
        
        print("\n" + "="*80)
        print("测试提示")
        print("="*80)
        print(f"\n使用以下命令运行分析工具:")
        print(f"  python dns_tunnel_analyzer.py -i {result['output_file']} -o analysis_result.json")
        print(f"\n分析工具应该能够:")
        print(f"  1. 识别 {result['tunnel_domain']} 为异常会话")
        print(f"  2. 还原出原始消息: {result['original_message'][:50]}...")
        
        # 保存信息到JSON
        if args.info_output:
            import json
            with open(args.info_output, 'w', encoding='utf-8') as f:
                json.dump(result, f, indent=2, ensure_ascii=False)
            print(f"\n生成信息已保存到: {args.info_output}")
        
        return 0
        
    except Exception as e:
        print(f"生成过程中发生错误: {e}")
        import traceback
        traceback.print_exc()
        return 1


if __name__ == '__main__':
    exit(main())
